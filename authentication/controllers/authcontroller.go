package controllers

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"burrow/database" // Corrected import path
	"burrow/models"   // Correctly imports from the central models package
)

func Hello(c *fiber.Ctx) error {
	return c.SendString("Hello, world!")
}

// registrationClosed is set by REGISTRATION=closed, for a private server:
// existing accounts keep working, nobody new can sign up.
func registrationClosed() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("REGISTRATION")), "closed")
}

// Register handles user registration
func Register(c *fiber.Ctx) error {
	fmt.Println("Received a registration request")

	if registrationClosed() {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "New accounts are closed on this server."})
	}

	if !guard.RegisterAllowed(c.IP()) {
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "Too many registrations from this address. Try again later."})
	}

	var data map[string]string
	if err := c.BodyParser(&data); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Failed to parse request body"})
	}

	// Check if email already exists, and handle potential database errors.
	var existingUser models.User
	err := database.DB.Where("email = ?", data["email"]).First(&existingUser).Error
	if err == nil {
		// If err is nil, a user was found.
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Email already exists"})
	} else if err != gorm.ErrRecordNotFound {
		// If the error is something other than "not found", it's a real database issue.
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Database error on user lookup"})
	}
	// If the error IS gorm.ErrRecordNotFound, we can safely proceed.

	// Hash password
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(data["password"]), bcrypt.DefaultCost)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to hash password"})
	}

	// Create new user, storing the hash in the correct field
	user := models.User{
		Name:         data["name"],
		Email:        data["email"],
		PasswordHash: string(hashedPassword), // Correctly uses PasswordHash
	}

	// Save user in database
	if err := database.DB.Create(&user).Error; err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to create user"})
	}

	return c.JSON(fiber.Map{"message": "User registered successfully"})
}

// Login handles user login and JWT token creation
func Login(c *fiber.Ctx) error {
	fmt.Println("Received a login request")

	var data map[string]string
	if err := c.BodyParser(&data); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Failed to parse request body"})
	}

	ip := c.IP()
	if blocked, wait := guard.Blocked(ip, data["email"]); blocked {
		c.Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"message": "Too many failed attempts. Try again later."})
	}

	// Check if user exists
	var user models.User
	if err := database.DB.Where("email = ?", data["email"]).First(&user).Error; err != nil {
		// Burn the same bcrypt time as a real check so response timing does not reveal which emails exist.
		_ = bcrypt.CompareHashAndPassword([]byte(dummyBcryptHash), []byte(data["password"]))
		guard.Failure(ip, data["email"])
		fmt.Println("User not found")
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"message": "Invalid credentials"})
	}

	// Compare passwords against the stored hash
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(data["password"])); err != nil {
		guard.Failure(ip, data["email"])
		fmt.Println("Invalid password")
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"message": "Invalid credentials"})
	}
	guard.Success(ip, data["email"])

	// Drop this user's expired sessions, then start a new one.
	database.DB.Where("user_id = ? AND expires_at < ?", user.ID, time.Now()).Delete(&models.RefreshToken{})
	resp, err := issueTokens(user.ID, "")
	if err != nil {
		fmt.Println("Error generating token:", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to generate token"})
	}
	resp["message"] = "Login successful"
	return c.Status(fiber.StatusOK).JSON(resp)
}

// User retrieves user info based on the authenticated user from middleware
func User(c *fiber.Ctx) error {
	fmt.Println("Request to get user info")

	userIDStr, ok := c.Locals("x-user-id").(string)
	if !ok {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Unauthorized"})
	}

	id, err := strconv.Atoi(userIDStr)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Invalid user ID"})
	}

	// Fetch user from DB
	var user models.User
	if err := database.DB.First(&user, id).Error; err != nil {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "User not found"})
	}

	return c.JSON(user)
}

// dummyBcryptHash is a real bcrypt hash (same cost as registrations) compared
// against when the email is unknown, so both paths take about the same time.
var dummyBcryptHash = func() string {
	h, _ := bcrypt.GenerateFromPassword([]byte("scale-dummy-password"), bcrypt.DefaultCost)
	return string(h)
}()
