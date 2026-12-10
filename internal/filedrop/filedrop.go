// Package filedrop implements the receiving and sending side of Burrow's file
// drop and clipboard share. It is pure logic (no WireGuard or IPC knowledge);
// the client wires in who is allowed to talk to it.
package filedrop

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultPort     = 7654
	DefaultMaxMB    = 2048
	MaxClipboardLen = 1 << 20
)

// Config configures a Receiver.
type Config struct {
	Dir       string                     // inbox directory
	MaxBytes  int64                      // per-file limit (<=0: unlimited)
	Authorize func(remoteIP string) bool // required; nil denies everyone
	Chown     func(path string)          // optional, called on created dirs/files
	OnClip    func(text string)          // optional, called after a clipboard text is saved
	Logf      func(format string, args ...any)
}

// Receiver is the HTTP handler for PUT /drop/<name> and POST /clip.
type Receiver struct {
	cfg Config
}

func NewReceiver(cfg Config) *Receiver {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Receiver{cfg: cfg}
}

func (r *Receiver) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/drop/", r.handleDrop)
	mux.HandleFunc("/clip", r.handleClip)
	return mux
}

func remoteIP(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return host
}

func (r *Receiver) authorized(w http.ResponseWriter, req *http.Request) bool {
	if r.cfg.Authorize == nil || !r.cfg.Authorize(remoteIP(req)) {
		r.cfg.Logf("filedrop: refused %s from %s", req.URL.Path, req.RemoteAddr)
		http.Error(w, "forbidden: not a trusted peer", http.StatusForbidden)
		return false
	}
	return true
}

// SanitizeName reduces a client-supplied name to a safe base name.
func SanitizeName(name string) (string, error) {
	if strings.ContainsRune(name, 0) {
		return "", errors.New("invalid file name")
	}
	n := strings.ReplaceAll(name, "\\", "/")
	if strings.Contains(n, "/") {
		return "", errors.New("file name must not contain path separators")
	}
	if n == "" || n == "." || n == ".." || strings.HasPrefix(n, ".") {
		return "", errors.New("invalid file name")
	}
	if len(n) > 200 {
		return "", errors.New("file name too long")
	}
	return n, nil
}

func (r *Receiver) ensureDir() error {
	if err := os.MkdirAll(r.cfg.Dir, 0o755); err != nil {
		return err
	}
	if r.cfg.Chown != nil {
		r.cfg.Chown(r.cfg.Dir)
	}
	return nil
}

// createUnique creates a new file named name in dir without ever overwriting an
// existing one ("a.txt", "a (1).txt", ...). O_EXCL makes this race-free.
func createUnique(dir, name string) (*os.File, string, error) {
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 0; i < 10000; i++ {
		cand := name
		if i > 0 {
			cand = fmt.Sprintf("%s (%d)%s", stem, i, ext)
		}
		p := filepath.Join(dir, cand)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err == nil {
			return f, p, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("too many files with the same name")
}

func (r *Receiver) handleDrop(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPut {
		http.Error(w, "use PUT", http.StatusMethodNotAllowed)
		return
	}
	if !r.authorized(w, req) {
		return
	}
	raw := strings.TrimPrefix(req.URL.EscapedPath(), "/drop/")
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		http.Error(w, "bad file name", http.StatusBadRequest)
		return
	}
	name, err := SanitizeName(decoded)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	max := r.cfg.MaxBytes
	if max > 0 && req.ContentLength > max {
		http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err := r.ensureDir(); err != nil {
		http.Error(w, "inbox unavailable", http.StatusInternalServerError)
		return
	}

	// Stream into a hidden temp file, then link into place under a unique name.
	tmp, err := os.CreateTemp(r.cfg.Dir, ".incoming-*")
	if err != nil {
		http.Error(w, "cannot create file", http.StatusInternalServerError)
		return
	}
	tmpPath := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	var src io.Reader = req.Body
	if max > 0 {
		src = io.LimitReader(req.Body, max+1)
	}
	n, err := io.Copy(tmp, src)
	if err != nil {
		http.Error(w, "upload interrupted", http.StatusBadRequest)
		return
	}
	if max > 0 && n > max {
		http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err := tmp.Close(); err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	final, err := moveUnique(tmpPath, r.cfg.Dir, name)
	if err != nil {
		http.Error(w, "cannot store file", http.StatusInternalServerError)
		return
	}
	done = true
	if r.cfg.Chown != nil {
		r.cfg.Chown(final)
	}
	r.cfg.Logf("filedrop: received %s (%d bytes) from %s", final, n, remoteIP(req))
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintln(w, filepath.Base(final))
}

// moveUnique renames tmp to dir/name, picking a free name atomically: it
// reserves the name with O_EXCL and then renames over the (empty) reservation.
func moveUnique(tmp, dir, name string) (string, error) {
	f, p, err := createUnique(dir, name)
	if err != nil {
		return "", err
	}
	_ = f.Close()
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(p)
		return "", err
	}
	_ = os.Chmod(p, 0o644)
	return p, nil
}

func (r *Receiver) handleClip(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	if !r.authorized(w, req) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, MaxClipboardLen+1))
	if err != nil {
		http.Error(w, "read failed", http.StatusBadRequest)
		return
	}
	if len(body) > MaxClipboardLen {
		http.Error(w, "clipboard too large (max 1 MiB)", http.StatusRequestEntityTooLarge)
		return
	}
	if err := r.ensureDir(); err != nil {
		http.Error(w, "inbox unavailable", http.StatusInternalServerError)
		return
	}
	name := "clipboard-" + time.Now().Format("20060102-150405") + ".txt"
	f, p, err := createUnique(r.cfg.Dir, name)
	if err != nil {
		http.Error(w, "cannot store clipboard", http.StatusInternalServerError)
		return
	}
	_, werr := f.Write(body)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(p)
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	if r.cfg.Chown != nil {
		r.cfg.Chown(p)
	}
	if r.cfg.OnClip != nil {
		r.cfg.OnClip(string(body))
	}
	r.cfg.Logf("filedrop: clipboard (%d bytes) from %s saved to %s", len(body), remoteIP(req), p)
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintln(w, filepath.Base(p))
}

// List returns the regular files in dir, newest first-agnostic (name order),
// skipping in-flight temp files.
func List(dir string) ([]os.DirEntry, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := ents[:0]
	for _, e := range ents {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}
