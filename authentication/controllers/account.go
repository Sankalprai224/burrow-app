package controllers

import (
	"github.com/gofiber/fiber/v2"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"burrow/database"
	"burrow/models"
)

// DeleteAccount permanently removes the signed-in user with their devices,
// shares and sessions. The password is asked again so that a stolen access
// token is not enough. Rows are hard-deleted so the email can be reused.
func DeleteAccount(c *fiber.Ctx) error {
	id, ok := userIDFrom(c)
	if !ok {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Unauthorized"})
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := c.BodyParser(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Failed to parse request body"})
	}
	var user models.User
	if err := database.DB.First(&user, id).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "Account not found"})
	}
	if blocked, _ := guard.Blocked(c.IP(), user.Email); blocked {
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "Too many failed attempts. Try again later."})
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(body.Password)) != nil {
		guard.Failure(c.IP(), user.Email)
		// 403, not 401: the session itself is fine.
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "Wrong password"})
	}
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		for _, q := range []struct {
			model any
			where string
			args  []any
		}{
			{&models.Share{}, "owner_user_id = ? OR grantee_user_id = ?", []any{id, id}},
			{&models.RefreshToken{}, "user_id = ?", []any{id}},
			{&models.Device{}, "user_id = ?", []any{id}},
			{&models.User{}, "id = ?", []any{id}},
		} {
			if err := tx.Unscoped().Where(q.where, q.args...).Delete(q.model).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to delete the account"})
	}
	return c.JSON(fiber.Map{"message": "Account deleted"})
}
