package models

import "time"

// Share grants another account limited access to ONE of the owner's devices.
// The grantee's devices may reach only the ports in Rules (JSON []PortRule),
// enforced by the owner's client firewall. Hard-deleted on revoke.
type Share struct {
	ID            uint `gorm:"primaryKey"`
	CreatedAt     time.Time
	OwnerUserID   uint   `gorm:"index;not null"`
	DeviceID      uint   `gorm:"not null;uniqueIndex:idx_share_device_grantee"`
	GranteeUserID uint   `gorm:"index;not null;uniqueIndex:idx_share_device_grantee"`
	Rules         string `gorm:"type:text;not null"`
	ExpiresAt     *time.Time
}

func (s Share) Active(now time.Time) bool {
	return s.ExpiresAt == nil || now.Before(*s.ExpiresAt)
}
