package routes

import (
	"burrow/authentication/controllers" // <-- 1. CLEANED UP: Single import for all controllers.
	"burrow/authentication/middleware"

	"github.com/gofiber/fiber/v2"
)

// 2. UPDATED: The function now accepts the StunController instance as a parameter.
func SetupRoutes(app *fiber.App, jwtSecret string, deviceSecret string, stunController *controllers.StunController) {
	app.Get("/", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"message": "Hello from Burrow API!",
		})
	})

	// Use the single 'controllers' package for all handlers
	app.Post("/api/register", controllers.Register)
	app.Post("/api/login", controllers.Login)

	// Protect routes with middleware
	app.Get("/api/user", middleware.JwtAuthMiddleware(jwtSecret), controllers.User)
	app.Delete("/api/user", middleware.JwtAuthMiddleware(jwtSecret), controllers.DeleteAccount)
	app.Post("/api/refresh", controllers.Refresh)
	app.Post("/api/logout", controllers.Logout)

	// Device registration and peer config routes
	app.Post("/api/devices/register", middleware.JwtAuthMiddleware(jwtSecret), controllers.RegisterDevice)
	app.Post("/api/devices/heartbeat", middleware.JwtAuthMiddleware(jwtSecret), controllers.Heartbeat)

	// 4. CLEANED UP: Removed the duplicate route definition.
	app.Get("/api/devices/:device_id/peers", middleware.JwtAuthMiddleware(jwtSecret), controllers.GetPeerConfig)

	// 3. FIXED: These now correctly use the 'stunController' variable passed into the function.
	app.Get("/api/poll", middleware.JwtAuthMiddleware(jwtSecret), stunController.Poll)
	app.Get("/api/stun", stunController.HandleStunRequest)

	// Sharing a device with another account (limited ports; see controllers.BuildPeerView).
	app.Post("/api/shares", middleware.JwtAuthMiddleware(jwtSecret), controllers.CreateShare)
	app.Get("/api/shares", middleware.JwtAuthMiddleware(jwtSecret), controllers.ListShares)
	app.Delete("/api/shares/:id", middleware.JwtAuthMiddleware(jwtSecret), controllers.DeleteShare)
}
