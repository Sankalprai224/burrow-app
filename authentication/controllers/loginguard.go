package controllers

import (
	"burrow/database"
	"strings"
	"time"
)

// Brute-force protection for /api/login and /api/register.
//
//   - A failed login counts against (email, source IP) and against the source IP.
//     6 failures for one email+IP, or 30 from one IP across emails, block further
//     attempts from that IP for the rest of a 15-minute window.
//   - Keying the email limit by IP as well means a stranger cannot lock the real
//     owner out by guessing wrong passwords from elsewhere.
//   - Registrations are limited to 10 per IP per hour.
//
// Counters live in Redis (already required by the server). If Redis is
// unreachable the guard fails open rather than locking everybody out.

const (
	loginWindow      = 15 * time.Minute
	maxFailPerEmail  = 6
	maxFailPerIP     = 30
	registerWindow   = time.Hour
	maxRegisterPerIP = 10
)

type counterStore interface {
	Incr(key string, ttl time.Duration) (int64, error) // add one; start the TTL on first use
	Get(key string) (int64, error)
	Del(key string) error
	TTL(key string) (time.Duration, error)
}

type loginGuard struct{ store counterStore }

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

func (g loginGuard) keys(ip, email string) (emailKey, ipKey string) {
	return "rl:login:fail:" + normEmail(email) + "|" + ip, "rl:login:failip:" + ip
}

// Blocked reports whether this attempt should be refused, and for how long.
func (g loginGuard) Blocked(ip, email string) (bool, time.Duration) {
	ek, ik := g.keys(ip, email)
	var wait time.Duration
	blocked := false
	for _, c := range []struct {
		key string
		max int64
	}{{ek, maxFailPerEmail}, {ik, maxFailPerIP}} {
		n, err := g.store.Get(c.key)
		if err != nil || n < c.max {
			continue
		}
		blocked = true
		if ttl, err := g.store.TTL(c.key); err == nil && ttl > wait {
			wait = ttl
		}
	}
	if blocked && wait <= 0 {
		wait = loginWindow
	}
	return blocked, wait
}

func (g loginGuard) Failure(ip, email string) {
	ek, ik := g.keys(ip, email)
	_, _ = g.store.Incr(ek, loginWindow)
	_, _ = g.store.Incr(ik, loginWindow)
}

func (g loginGuard) Success(ip, email string) {
	ek, _ := g.keys(ip, email)
	_ = g.store.Del(ek)
}

// RegisterAllowed counts the attempt and reports whether it is within limits.
func (g loginGuard) RegisterAllowed(ip string) bool {
	n, err := g.store.Incr("rl:register:"+ip, registerWindow)
	return err != nil || n <= maxRegisterPerIP
}

// redisCounters implements counterStore on the shared Redis client.
type redisCounters struct{}

func (redisCounters) Incr(key string, ttl time.Duration) (int64, error) {
	n, err := database.Rdb.Incr(database.Ctx, key).Result()
	if err == nil && n == 1 {
		_ = database.Rdb.Expire(database.Ctx, key, ttl).Err()
	}
	return n, err
}

func (redisCounters) Get(key string) (int64, error) {
	return database.Rdb.Get(database.Ctx, key).Int64()
}

func (redisCounters) Del(key string) error { return database.Rdb.Del(database.Ctx, key).Err() }

func (redisCounters) TTL(key string) (time.Duration, error) {
	return database.Rdb.TTL(database.Ctx, key).Result()
}

var guard = loginGuard{store: redisCounters{}}
