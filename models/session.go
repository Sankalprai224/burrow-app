package models

import "time"

// RefreshToken is one issued refresh token. Only its SHA-256 hash is stored.
// Tokens rotate on every use; all rotations of one login share a Family so the
// whole login can be revoked at once.
type RefreshToken struct {
	ID        uint   `gorm:"primaryKey"`
	UserID    uint   `gorm:"index;not null"`
	Family    string `gorm:"index;not null"`
	TokenHash string `gorm:"uniqueIndex;not null"`
	ExpiresAt time.Time
	UsedAt    *time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}
