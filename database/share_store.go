package database

import (
	"burrow/models"
	"strings"
	"time"

	"gorm.io/gorm/clause"
)

// UpsertShare creates a share or replaces the rules/expiry of an existing one
// for the same (device, grantee) pair.
func UpsertShare(s *models.Share) error {
	return DB.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "device_id"}, {Name: "grantee_user_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"rules", "expires_at", "owner_user_id"}),
	}).Create(s).Error
}

// SharesForUser returns every unexpired share where the user is the owner or the grantee.
func SharesForUser(userID uint, now time.Time) ([]models.Share, error) {
	var out []models.Share
	err := DB.Where("(owner_user_id = ? OR grantee_user_id = ?) AND (expires_at IS NULL OR expires_at > ?)", userID, userID, now).
		Find(&out).Error
	return out, err
}

func FindShare(id uint) (*models.Share, error) {
	var s models.Share
	err := DB.First(&s, id).Error
	return &s, err
}

func DeleteShare(id uint) error {
	return DB.Delete(&models.Share{}, id).Error
}

func FindUserByEmail(email string) (*models.User, error) {
	var u models.User
	err := DB.Where("lower(email) = ?", strings.ToLower(strings.TrimSpace(email))).First(&u).Error
	return &u, err
}

func FindDevicesByIDs(ids []uint) ([]models.Device, error) {
	var out []models.Device
	if len(ids) == 0 {
		return out, nil
	}
	err := DB.Where("id IN ?", ids).Find(&out).Error
	return out, err
}

func FindUserByID(id uint) (*models.User, error) {
	var u models.User
	err := DB.First(&u, id).Error
	return &u, err
}
