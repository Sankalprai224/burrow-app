package filedrop

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newRecv(t *testing.T, max int64, allow func(string) bool, clip func(string)) (*Receiver, string) {
	dir := filepath.Join(t.TempDir(), "inbox")
	return NewReceiver(Config{Dir: dir, MaxBytes: max, Authorize: allow, OnClip: clip}), dir
}

func do(h http.Handler, method, target, remote string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.RemoteAddr = remote + ":40000"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func allowOnly(ip string) func(string) bool { return func(s string) bool { return s == ip } }

func TestUploadAndAuthorization(t *testing.T) {
	r, dir := newRecv(t, 1024, allowOnly("100.64.0.2"), nil)
	h := r.Handler()
	if rr := do(h, "PUT", "/drop/a.txt", "100.64.0.9", []byte("x")); rr.Code != 403 {
		t.Fatalf("unauthorized got %d", rr.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.txt")); err == nil {
		t.Fatal("file written for unauthorized peer")
	}
	if rr := do(h, "PUT", "/drop/a.txt", "100.64.0.2", []byte("hello")); rr.Code != 201 {
		t.Fatalf("got %d %s", rr.Code, rr.Body)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "a.txt"))
	if string(b) != "hello" {
		t.Fatalf("content %q", b)
	}
	if rr := do(h, "GET", "/drop/a.txt", "100.64.0.2", nil); rr.Code != 405 {
		t.Fatalf("GET got %d", rr.Code)
	}
	nilAuth := NewReceiver(Config{Dir: dir}).Handler()
	if rr := do(nilAuth, "PUT", "/drop/z", "100.64.0.2", []byte("x")); rr.Code != 403 {
		t.Fatalf("nil authorize must deny, got %d", rr.Code)
	}
}

func TestPathTraversal(t *testing.T) {
	r, dir := newRecv(t, 1024, func(string) bool { return true }, nil)
	h := r.Handler()
	for _, p := range []string{"/drop/..", "/drop/.hidden", "/drop/%2e%2e%2fevil", "/drop/..%2Fevil", "/drop/a%2Fb", "/drop/a%5Cb", "/drop/", "/drop/%00x"} {
		if rr := do(h, "PUT", p, "1.1.1.1", []byte("x")); rr.Code == 201 || rr.Code < 300 {
			t.Errorf("%s: got %d", p, rr.Code)
		}
	}
	parent := filepath.Dir(dir)
	ents, _ := os.ReadDir(parent)
	for _, e := range ents {
		if e.Name() != "inbox" {
			t.Errorf("escaped inbox: %s", e.Name())
		}
	}
	for _, bad := range []string{"", ".", "..", ".x", "a/b", `a\b`} {
		if _, err := SanitizeName(bad); err == nil {
			t.Errorf("SanitizeName(%q) accepted", bad)
		}
	}
	if n, err := SanitizeName("my file (1).txt"); err != nil || n != "my file (1).txt" {
		t.Errorf("good name rejected: %q %v", n, err)
	}
}

func TestSizeLimit(t *testing.T) {
	r, dir := newRecv(t, 10, func(string) bool { return true }, nil)
	h := r.Handler()
	if rr := do(h, "PUT", "/drop/ok", "1.1.1.1", bytes.Repeat([]byte("a"), 10)); rr.Code != 201 {
		t.Fatalf("exact size got %d", rr.Code)
	}
	if rr := do(h, "PUT", "/drop/big", "1.1.1.1", bytes.Repeat([]byte("a"), 11)); rr.Code != 413 {
		t.Fatalf("over size got %d", rr.Code)
	}
	// unknown length (chunked) body must also be capped and cleaned up
	req := httptest.NewRequest("PUT", "/drop/chunk", strings.NewReader(strings.Repeat("a", 50)))
	req.ContentLength = -1
	req.RemoteAddr = "1.1.1.1:1"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 413 {
		t.Fatalf("chunked over size got %d", rr.Code)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != "ok" {
		t.Fatalf("leftovers: %v", ents)
	}
}

func TestNoOverwrite(t *testing.T) {
	r, dir := newRecv(t, 1024, func(string) bool { return true }, nil)
	h := r.Handler()
	for _, c := range []string{"one", "two", "three"} {
		if rr := do(h, "PUT", "/drop/f.txt", "1.1.1.1", []byte(c)); rr.Code != 201 {
			t.Fatal(rr.Code)
		}
	}
	for name, want := range map[string]string{"f.txt": "one", "f (1).txt": "two", "f (2).txt": "three"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(b) != want {
			t.Errorf("%s: %q %v", name, b, err)
		}
	}
}

type failBody struct{ n int }

func (f *failBody) Read(p []byte) (int, error) {
	if f.n == 0 {
		return 0, http.ErrBodyReadAfterClose
	}
	f.n--
	copy(p, "abc")
	return 3, nil
}

func TestPartialCleanup(t *testing.T) {
	r, dir := newRecv(t, 1024, func(string) bool { return true }, nil)
	req := httptest.NewRequest("PUT", "/drop/broken", &failBody{n: 2})
	req.ContentLength = -1
	req.RemoteAddr = "1.1.1.1:1"
	rr := httptest.NewRecorder()
	r.Handler().ServeHTTP(rr, req)
	if rr.Code == 201 {
		t.Fatal("broken upload accepted")
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 0 {
		t.Fatalf("partial file left: %v", ents)
	}
}

func TestClip(t *testing.T) {
	var got string
	r, dir := newRecv(t, 1024, allowOnly("1.1.1.1"), func(s string) { got = s })
	h := r.Handler()
	if rr := do(h, "POST", "/clip", "2.2.2.2", []byte("x")); rr.Code != 403 || got != "" {
		t.Fatalf("unauthorized clip %d %q", rr.Code, got)
	}
	if rr := do(h, "POST", "/clip", "1.1.1.1", []byte("hi there")); rr.Code != 201 || got != "hi there" {
		t.Fatalf("clip %d %q", rr.Code, got)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || !strings.HasPrefix(ents[0].Name(), "clipboard-") {
		t.Fatalf("clip file: %v", ents)
	}
	if rr := do(h, "POST", "/clip", "1.1.1.1", bytes.Repeat([]byte("a"), MaxClipboardLen+1)); rr.Code != 413 {
		t.Fatalf("oversize clip %d", rr.Code)
	}
}
