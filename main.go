package main

import (
	"encoding/json"
	"log"
	"os"
	"time"

	"burrow/authentication/controllers"
	"burrow/authentication/routes"
	"burrow/database"
	"burrow/internal/relaytoken"

	"github.com/gofiber/fiber/v2"
	"github.com/joho/godotenv"
)

const allDevicesCacheKey = "cache:all_devices"

const deviceCacheUpdateInterval = 10 * time.Second

func main() {
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, using environment variables")
	}

	database.Connect()

	database.ConnectRedis()

	controllers.InitIPAllocator()

	refreshDeviceCache()

	go func() {
		ticker := time.NewTicker(deviceCacheUpdateInterval)
		defer ticker.Stop()
		for range ticker.C {
			refreshDeviceCache()
		}
	}()

	app := fiber.New()

	jwtSecret := os.Getenv("JWT_SECRET")
	if jwtSecret == "" {
		log.Fatal("JWT_SECRET is not set in the environment")
	}

	deviceSecret := os.Getenv("DEVICE_AUTH_SECRET")
	if deviceSecret == "" {
		log.Fatal("DEVICE_AUTH_SECRET is not set in the environment")
	}

	if k := os.Getenv("RELAY_TOKEN_KEY"); k != "" {
		priv, err := relaytoken.ParsePrivateSeed(k)
		if err != nil {
			log.Fatalf("RELAY_TOKEN_KEY: %v", err)
		}
		controllers.SetRelayTokenKey(priv)
		log.Println("relay tokens enabled")
	} else {
		log.Println("WARNING: RELAY_TOKEN_KEY not set - relay tokens disabled, relays must use the legacy shared key")
	}

	stunController := controllers.NewStunController(jwtSecret)

	routes.SetupRoutes(app, jwtSecret, deviceSecret, stunController)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf("Starting server on port %s...", port)
	// TLS is opt-in so an existing plain-HTTP deployment (and clients that use
	// http://) keep working. Enable with CONTROL_TLS=1 once clients use https://.
	if os.Getenv("CONTROL_TLS") == "1" {
		if err := app.ListenTLS(":"+port, "cert.pem", "key.pem"); err != nil {
			log.Fatalf("Failed to start server: %v", err)
		}
	} else if os.Getenv("CONTROL_TLS") == "both" {
		// HTTPS and plain HTTP on the same port; new clients use https://, old ones keep working.
		ln, err := newMuxListener(":"+port, "cert.pem", "key.pem")
		if err != nil {
			log.Fatalf("Failed to start HTTPS listener: %v", err)
		}
		log.Println("serving HTTPS and plain HTTP on one port (CONTROL_TLS=both); retire plain HTTP once all clients use https://")
		if err := app.Listener(ln); err != nil {
			log.Fatalf("Failed to start server: %v", err)
		}
	} else {
		log.Println("WARNING: serving plain HTTP - passwords and tokens cross the network unencrypted. Set CONTROL_TLS=both (HTTPS + HTTP on one port) or CONTROL_TLS=1 (HTTPS only).")
		if err := app.Listen(":" + port); err != nil {
			log.Fatalf("Failed to start server: %v", err)
		}
	}
}

func refreshDeviceCache() {
	log.Println("Updating device cache from PostgreSQL...")
	devices, err := database.GetAllDevices()
	if err != nil {
		log.Printf("Error fetching devices for cache update: %v", err)
		return
	}
	var data []byte
	if len(devices) > 0 {
		data, err = json.Marshal(devices)
		if err != nil {
			log.Printf("Error marshaling devices for cache: %v", err)
			return
		}
	} else {
		data = []byte("[]")
	}
	if err := database.Rdb.Set(database.Ctx, allDevicesCacheKey, data, 0).Err(); err != nil {
		log.Printf("Error setting device cache in Redis: %v", err)
	}
}
