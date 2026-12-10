package controllers

import (
	"testing"
	"time"

	"burrow/models"
)

func TestJudgeRefresh(t *testing.T) {
	now := time.Now()
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	live := models.RefreshToken{ExpiresAt: now.Add(time.Hour)}
	cases := []struct {
		name          string
		expires       time.Duration
		used, revoked *time.Time
		want          refreshVerdict
	}{
		{"fresh", time.Hour, nil, nil, refreshOK},
		{"expired", -time.Second, nil, nil, refreshReject},
		{"revoked", time.Hour, nil, at(-time.Minute), refreshReject},
		{"retried at once", time.Hour, at(-time.Second), nil, refreshOK},
		{"replayed later", time.Hour, at(-time.Hour), nil, refreshStolen},
	}
	for _, c := range cases {
		tok := live
		tok.ExpiresAt, tok.UsedAt, tok.RevokedAt = now.Add(c.expires), c.used, c.revoked
		if got := judgeRefresh(tok, now); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}
