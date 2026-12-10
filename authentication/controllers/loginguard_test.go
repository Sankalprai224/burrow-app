package controllers

import (
	"errors"
	"golang.org/x/crypto/bcrypt"
	"testing"
	"time"
)

type fakeStore struct{ n map[string]int64 }

func newFake() *fakeStore                                          { return &fakeStore{n: map[string]int64{}} }
func (f *fakeStore) Incr(k string, _ time.Duration) (int64, error) { f.n[k]++; return f.n[k], nil }
func (f *fakeStore) Get(k string) (int64, error) {
	v, ok := f.n[k]
	if !ok {
		return 0, errors.New("nil")
	}
	return v, nil
}
func (f *fakeStore) Del(k string) error                { delete(f.n, k); return nil }
func (f *fakeStore) TTL(string) (time.Duration, error) { return 10 * time.Minute, nil }

func TestLoginBlocksAfterSixFailuresPerEmailAndIP(t *testing.T) {
	g := loginGuard{store: newFake()}
	for i := 0; i < maxFailPerEmail; i++ {
		if b, _ := g.Blocked("1.2.3.4", "A@x.io"); b {
			t.Fatalf("blocked too early at %d", i)
		}
		g.Failure("1.2.3.4", "a@x.io") // email is case-insensitive
	}
	b, wait := g.Blocked("1.2.3.4", " a@X.io ")
	if !b || wait <= 0 {
		t.Fatalf("should be blocked with a wait, got %v %v", b, wait)
	}
}

func TestOwnerNotLockedOutByStrangerElsewhere(t *testing.T) {
	g := loginGuard{store: newFake()}
	for i := 0; i < 20; i++ {
		g.Failure("6.6.6.6", "victim@x.io") // attacker's IP
	}
	if b, _ := g.Blocked("1.2.3.4", "victim@x.io"); b {
		t.Fatal("the real owner on another IP must still be able to log in")
	}
	if b, _ := g.Blocked("6.6.6.6", "victim@x.io"); !b {
		t.Fatal("the attacker's IP must be blocked")
	}
}

func TestSuccessResetsEmailCounter(t *testing.T) {
	g := loginGuard{store: newFake()}
	for i := 0; i < maxFailPerEmail-1; i++ {
		g.Failure("1.1.1.1", "a@x.io")
	}
	g.Success("1.1.1.1", "a@x.io")
	g.Failure("1.1.1.1", "a@x.io")
	if b, _ := g.Blocked("1.1.1.1", "a@x.io"); b {
		t.Fatal("a success must reset the per-email counter")
	}
}

func TestPerIPLimitAcrossEmails(t *testing.T) {
	g := loginGuard{store: newFake()}
	for i := 0; i < maxFailPerIP; i++ {
		g.Failure("9.9.9.9", string(rune('a'+i%26))+string(rune('a'+i/26))+"@x.io")
	}
	if b, _ := g.Blocked("9.9.9.9", "fresh@x.io"); !b {
		t.Fatal("password-spraying from one IP across many emails must be blocked")
	}
}

func TestRegisterLimit(t *testing.T) {
	g := loginGuard{store: newFake()}
	for i := 0; i < maxRegisterPerIP; i++ {
		if !g.RegisterAllowed("1.1.1.1") {
			t.Fatalf("refused too early at %d", i)
		}
	}
	if g.RegisterAllowed("1.1.1.1") {
		t.Fatal("11th registration from one IP must be refused")
	}
	if !g.RegisterAllowed("2.2.2.2") {
		t.Fatal("other IPs are unaffected")
	}
}

func TestDummyHashIsRealBcrypt(t *testing.T) {
	start := time.Now()
	_ = bcryptCompareForTest(dummyBcryptHash, "x")
	if time.Since(start) < 5*time.Millisecond {
		t.Fatal("dummy hash compare returned instantly: it is not a valid bcrypt hash, so timing would reveal unknown emails")
	}
}

func bcryptCompareForTest(hash, pw string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw))
}
