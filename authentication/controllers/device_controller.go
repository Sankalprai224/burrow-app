package controllers

import (
	"burrow/database"
	"burrow/ipmanager"
	"burrow/models"
	"burrow/pkg/types"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

const deviceHeartbeatTTL = 90 * time.Second

var ipAllocator *ipmanager.IPAllocator

type RegisterDeviceRequest struct {
	PublicKey string `json:"public_key"`
	Name      string `json:"name,omitempty"` // friendly device name (hostname)
}

// cleanDeviceName keeps printable ASCII/letters, trims and caps the length.
func cleanDeviceName(s string) string {
	var b []rune
	for _, r := range s {
		if r == ' ' || r == '-' || r == '_' || r == '.' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			b = append(b, r)
		}
		if len(b) >= 48 {
			break
		}
	}
	return strings.TrimSpace(string(b))
}

type HeartbeatRequest struct {
	SrflxEndpoint *types.Endpoint  `json:"srflx_endpoint"`
	HostEndpoints []types.Endpoint `json:"host_endpoints"`
}

type PeerConfig struct {
	PublicKey  string           `json:"public_key"`
	AllowedIPs []string         `json:"allowed_ips"`
	Endpoints  []types.Endpoint `json:"endpoints,omitempty"`
	Name       string           `json:"name,omitempty"`
	Access     string           `json:"access,omitempty"`
	Inbound    []types.PortRule `json:"inbound,omitempty"`
}

func InitIPAllocator() {
	var err error
	ipAllocator, err = ipmanager.NewIPAllocator("100.64.0.0/16")
	if err != nil {
		log.Fatalf("Failed to initialize IP allocator: %v", err)
	}
}

func RegisterDevice(c *fiber.Ctx) error {
	// An access token outlives a deleted account by a few minutes.
	if id, ok := userIDFrom(c); !ok || database.DB.First(&models.User{}, id).Error != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Account not found"})
	}
	var req RegisterDeviceRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "Invalid request body"})
	}

	userIDStr, ok := c.Locals("x-user-id").(string)
	if !ok {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Could not get user ID from token"})
	}
	userID_64, err := strconv.ParseUint(userIDStr, 10, 32)
	if err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Invalid user ID format in token"})
	}
	userID := uint(userID_64)

	if raw, derr := base64.StdEncoding.DecodeString(req.PublicKey); derr != nil || len(raw) != 32 {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "public_key must be a base64-encoded 32-byte WireGuard key"})
	}

	device, err := database.FindDeviceByPublicKey(req.PublicKey)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			log.Printf("Registering new device with public key: %s", req.PublicKey)
			ip, err := ipAllocator.AllocateCIDR(16)
			if err != nil {
				return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "IP allocation failed"})
			}
			newDevice := &models.Device{
				PublicKey:  req.PublicKey,
				AssignedIP: ip,
				UserID:     userID,
				Name:       cleanDeviceName(req.Name),
			}
			if err := database.CreateDevice(newDevice); err != nil {
				ipAllocator.ReleaseCIDR(ip)
				return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to create device"})
			}
			return c.JSON(fiber.Map{
				"assigned_ip": newDevice.AssignedIP,
				"message":     "Registration successful",
				"relay_token": RelayTokenFor(req.PublicKey),
			})
		}
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Database error"})
	}
	// A public key belongs to exactly one user. Never hand out another user's
	// device details, and above all never a relay token for it.
	if device.UserID != userID {
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "This device key is registered to another account"})
	}
	if n := cleanDeviceName(req.Name); n != "" && n != device.Name {
		device.Name = n
		if err := database.UpdateDevice(device); err != nil {
			log.Printf("Failed to update device name: %v", err)
		}
	}
	log.Printf("Device with public key %s already registered.", req.PublicKey)
	return c.JSON(fiber.Map{
		"assigned_ip": device.AssignedIP,
		"message":     "Device already registered",
		"relay_token": RelayTokenFor(req.PublicKey),
	})
}

func Heartbeat(c *fiber.Ctx) error {
	var req HeartbeatRequest
	if len(c.Body()) > 16*1024 {
		return c.Status(http.StatusRequestEntityTooLarge).JSON(fiber.Map{"error": "heartbeat too large"})
	}
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "Invalid request body"})
	}

	clientPubKey := c.Get("X-Device-Public-Key")
	if clientPubKey == "" {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "Missing X-Device-Public-Key header"})
	}

	// Verify the device belongs to the authenticated user
	userIDStr, ok := c.Locals("x-user-id").(string)
	if !ok {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Could not get user ID from token"})
	}
	userID, err := strconv.ParseUint(userIDStr, 10, 32)
	if err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Invalid user ID format"})
	}
	ownerDevice, err := database.FindDeviceByPublicKey(clientPubKey)
	if err != nil {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "Device not registered"})
	}
	if ownerDevice.UserID != uint(userID) {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "Device does not belong to authenticated user"})
	}

	redisKey := fmt.Sprintf("device:endpoints:%s", clientPubKey)

	// Combine all endpoints into one list, keeping only plausible peer addresses.
	allEndpoints := append([]types.Endpoint(nil), req.HostEndpoints...)
	if req.SrflxEndpoint != nil {
		allEndpoints = append(allEndpoints, *req.SrflxEndpoint)
	}
	allEndpoints, dropped := SanitizeEndpoints(allEndpoints)
	if dropped > 0 {
		log.Printf("heartbeat from %.8s: ignored %d invalid endpoint(s)", clientPubKey, dropped)
	}

	if len(allEndpoints) == 0 {
		// No endpoints, maybe just clear the key?
		database.Rdb.Del(database.Ctx, redisKey)
		return c.Status(http.StatusOK).JSON(fiber.Map{"message": "Heartbeat received (no endpoints)"})
	}

	// Serialize the list of endpoints to JSON
	endpointsJSON, err := json.Marshal(allEndpoints)
	if err != nil {
		log.Printf("Failed to marshal endpoints for %s: %v", clientPubKey, err)
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to process endpoints"})
	}

	// Store the JSON string in Redis
	err = database.Rdb.Set(database.Ctx, redisKey, string(endpointsJSON), deviceHeartbeatTTL).Err()
	if err != nil {
		log.Printf("Failed to set heartbeat in Redis for %s: %v", clientPubKey, err)
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to process heartbeat"})
	}

	return c.Status(http.StatusOK).JSON(fiber.Map{"message": "Heartbeat received"})
}

func GetPeerConfig(c *fiber.Ctx) error {
	clientPubKey := c.Params("device_id")
	if clientPubKey == "" {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "Device public key is required"})
	}

	// Verify the device belongs to the authenticated user
	userIDStr, ok := c.Locals("x-user-id").(string)
	if !ok {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Could not get user ID from token"})
	}
	userID, err := strconv.ParseUint(userIDStr, 10, 32)
	if err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Invalid user ID format"})
	}
	ownerDevice, err := database.FindDeviceByPublicKey(clientPubKey)
	if err != nil {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "Device not registered"})
	}
	if ownerDevice.UserID != uint(userID) {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "Device does not belong to authenticated user"})
	}

	// **CHANGE**: Step 1 - Fetch the device list from the Redis cache or fallback to PostgreSQL.
	var allDevices []models.Device
	cachedDevicesJSON, err := database.Rdb.Get(database.Ctx, "cache:all_devices").Result()
	if err != nil {
		log.Printf("Cache miss, falling back to PostgreSQL: %v", err)
		allDevices, err = database.GetAllDevices()
		if err != nil {
			log.Printf("PostgreSQL fallback also failed: %v", err)
			return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to retrieve peer list"})
		}
	} else {
		// **CHANGE**: Step 2 - Deserialize the JSON and filter out the current client.
		if err := json.Unmarshal([]byte(cachedDevicesJSON), &allDevices); err != nil {
			log.Printf("Failed to unmarshal cached devices: %v", err)
			return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to parse peer list"})
		}
	}

	shares, err := database.SharesForUser(uint(userID), time.Now())
	if err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to retrieve peer list"})
	}
	view := BuildPeerView(*ownerDevice, allDevices, shares, time.Now())
	peers := make([]models.Device, 0, len(view))
	access := map[string]PeerView{}
	for _, pv := range view {
		peers = append(peers, pv.Device)
		access[pv.Device.PublicKey] = pv
	}

	// **NO CHANGE**: Step 3 - The logic to check for online peers remains the same.
	// We still check for live endpoints for each peer from the cached list.
	peerConfigs := make([]PeerConfig, 0, len(peers))
	for _, peer := range peers {
		redisKey := fmt.Sprintf("device:endpoints:%s", peer.PublicKey)
		//endpoint, err := database.Rdb.Get(database.Ctx, redisKey).Result()
		//if err == redis.Nil {
		//	continue // Peer is offline
		//} else if err != nil {
		//	log.Printf("Could not get endpoint for peer %s from Redis: %v", peer.PublicKey, err)
		//continue
		//}
		//	peerConfigs = append(peerConfigs, PeerConfig{
		//		PublicKey:  peer.PublicKey,
		//		AllowedIPs: []string{peer.AssignedIP},
		//		Endpoint:   endpoint,
		//	})

		endpointsJSON, err := database.Rdb.Get(database.Ctx, redisKey).Result()
		if err == redis.Nil {
			continue // Peer is offline
		} else if err != nil {
			log.Printf("Could not get endpoints for peer %s: %v", peer.PublicKey, err)
			continue
		}

		var endpoints []types.Endpoint
		if err := json.Unmarshal([]byte(endpointsJSON), &endpoints); err != nil {
			log.Printf("Failed to unmarshal endpoints for peer %s: %v", peer.PublicKey, err)
			continue
		}

		peerConfigs = append(peerConfigs, PeerConfig{
			PublicKey:  peer.PublicKey,
			AllowedIPs: []string{peer.AssignedIP},
			Endpoints:  endpoints,
			Name:       peer.Name,
			Access:     access[peer.PublicKey].Access,
			Inbound:    access[peer.PublicKey].Inbound,
		})

	}

	//return c.JSON(fiber.Map{
	//	"peer_configs": peerConfigs,
	return c.JSON(fiber.Map{
		"peers": peerConfigs,
	})
}
