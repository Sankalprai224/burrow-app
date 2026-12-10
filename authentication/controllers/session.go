package controllers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v4"
	"gorm.io/gorm"

	"burrow/database"
	"burrow/models"
)

const (
	accessTokenTTL  = 15 * time.Minute
	refreshTokenTTL = 30 * 24 * time.Hour // sliding: restarts on every rotation
	// refreshReuseGrace allows a just-rotated token to be presented again, so a
	// lost response or two client processes refreshing together do not look
	// like theft.
	refreshReuseGrace = 30 * time.Second
)

type refreshVerdict int

const (
	refreshOK     refreshVerdict = iota
	refreshReject                // expired or revoked
	refreshStolen                // already rotated long ago: revoke the login
)

func judgeRefresh(t models.RefreshToken, now time.Time) refreshVerdict {
	switch {
	case t.RevokedAt != nil || !now.Before(t.ExpiresAt):
		return refreshReject
	case t.UsedAt != nil && now.Sub(*t.UsedAt) > refreshReuseGrace:
		return refreshStolen
	}
	return refreshOK
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// issueTokens creates an access token and a new refresh token in family
// (empty family starts a new login) and returns the response body.
func issueTokens(userID uint, family string) (fiber.Map, error) {
	now := time.Now()
	access, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": strconv.FormatUint(uint64(userID), 10),
		"exp": now.Add(accessTokenTTL).Unix(),
	}).SignedString([]byte(os.Getenv("JWT_SECRET")))
	if err != nil {
		return nil, err
	}
	refresh, err := randomToken()
	if err != nil {
		return nil, err
	}
	if family == "" {
		if family, err = randomToken(); err != nil {
			return nil, err
		}
	}
	err = database.DB.Create(&models.RefreshToken{
		UserID: userID, Family: family, TokenHash: hashToken(refresh), ExpiresAt: now.Add(refreshTokenTTL),
	}).Error
	if err != nil {
		return nil, err
	}
	return fiber.Map{
		"token":         access,
		"refresh_token": refresh,
		"expires_in":    int(accessTokenTTL.Seconds()),
	}, nil
}

func revokeFamily(family string) error {
	return database.DB.Model(&models.RefreshToken{}).
		Where("family = ? AND revoked_at IS NULL", family).
		Update("revoked_at", time.Now()).Error
}

func findRefresh(c *fiber.Ctx) (models.RefreshToken, error) {
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	var row models.RefreshToken
	if err := c.BodyParser(&body); err != nil || body.RefreshToken == "" {
		return row, gorm.ErrRecordNotFound
	}
	err := database.DB.Where("token_hash = ?", hashToken(body.RefreshToken)).First(&row).Error
	return row, err
}

// Refresh exchanges a refresh token for a new access and refresh token.
func Refresh(c *fiber.Ctx) error {
	denied := func() error {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Session expired. Log in again."})
	}
	failed := func() error {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to refresh session"})
	}
	row, err := findRefresh(c)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return denied()
	} else if err != nil {
		return failed()
	}
	switch judgeRefresh(row, time.Now()) {
	case refreshReject:
		return denied()
	case refreshStolen:
		if err := revokeFamily(row.Family); err != nil {
			return failed()
		}
		return denied()
	}
	var user models.User
	if err := database.DB.First(&user, row.UserID).Error; errors.Is(err, gorm.ErrRecordNotFound) {
		return denied()
	} else if err != nil {
		return failed()
	}
	if row.UsedAt == nil {
		if err := database.DB.Model(&row).Update("used_at", time.Now()).Error; err != nil {
			return failed()
		}
	}
	resp, err := issueTokens(row.UserID, row.Family)
	if err != nil {
		return failed()
	}
	return c.JSON(resp)
}

// Logout revokes the login the refresh token belongs to. Holding the refresh
// token is the authorisation, so it works after the access token has expired.
// Access tokens already issued stay valid until they expire.
func Logout(c *fiber.Ctx) error {
	row, err := findRefresh(c)
	if err == nil {
		err = revokeFamily(row.Family)
	}
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to log out"})
	}
	return c.Status(fiber.StatusAccepted).JSON(fiber.Map{"message": "Logout successful"})
}
