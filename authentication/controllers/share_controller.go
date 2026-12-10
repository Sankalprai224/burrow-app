package controllers

import (
	"burrow/database"
	"burrow/models"
	"burrow/pkg/types"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
)

type createShareRequest struct {
	DevicePublicKey string `json:"device_public_key"`
	DeviceName      string `json:"device_name"` // alternative to the key: one of MY devices by name
	GranteeEmail    string `json:"grantee_email"`
	Ports           string `json:"ports"`
	Hours           int    `json:"hours"` // 0 = no expiry
}

// ShareView is the API shape for listing shares.
type ShareView struct {
	ID           uint      `json:"id"`
	DeviceName   string    `json:"device_name"`
	DeviceIP     string    `json:"device_ip"`
	OwnerEmail   string    `json:"owner_email,omitempty"`
	GranteeEmail string    `json:"grantee_email,omitempty"`
	Ports        string    `json:"ports"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
}

func userIDFrom(c *fiber.Ctx) (uint, bool) {
	s, ok := c.Locals("x-user-id").(string)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint(n), true
}

// CreateShare: POST /api/shares. The caller must own the device.
func CreateShare(c *fiber.Ctx) error {
	uid, ok := userIDFrom(c)
	if !ok {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Could not get user ID from token"})
	}
	var req createShareRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "Invalid request body"})
	}
	rules, err := ParsePortSpec(req.Ports)
	if err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	if req.Hours < 0 || req.Hours > 24*365 {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "hours must be 0-8760"})
	}

	var device *models.Device
	switch {
	case req.DevicePublicKey != "":
		device, err = database.FindDeviceByPublicKey(req.DevicePublicKey)
	case req.DeviceName != "":
		all, e := database.GetAllDevices()
		if e != nil {
			return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Database error"})
		}
		matches := 0
		for i := range all {
			if all[i].UserID == uid && all[i].Name == req.DeviceName {
				device = &all[i]
				matches++
			}
		}
		if matches > 1 {
			return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "several of your devices have that name; use the public key"})
		}
		if matches == 0 {
			err = errNoDevice
		}
	default:
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "give device_public_key or device_name"})
	}
	// A device you do not own looks the same as one that does not exist.
	if err != nil || device == nil || device.UserID != uid {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "device not found on your account"})
	}

	grantee, err := database.FindUserByEmail(req.GranteeEmail)
	if err != nil || grantee.ID == 0 {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "no account with that email"})
	}
	if grantee.ID == uid {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "that is your own account; your devices already see each other"})
	}

	raw, _ := json.Marshal(rules)
	sh := &models.Share{OwnerUserID: uid, DeviceID: device.ID, GranteeUserID: grantee.ID, Rules: string(raw)}
	if req.Hours > 0 {
		t := time.Now().Add(time.Duration(req.Hours) * time.Hour)
		sh.ExpiresAt = &t
	}
	if err := database.UpsertShare(sh); err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "could not save share"})
	}
	return c.JSON(fiber.Map{"message": "shared", "ports": FormatPortRules(rules)})
}

var errNoDevice = &fiber.Error{Code: http.StatusNotFound, Message: "no such device"}

// ListShares: GET /api/shares -> {"owned": [...], "received": [...]}.
func ListShares(c *fiber.Ctx) error {
	uid, ok := userIDFrom(c)
	if !ok {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Could not get user ID from token"})
	}
	shares, err := database.SharesForUser(uid, time.Now())
	if err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Database error"})
	}
	ids := make([]uint, 0, len(shares))
	for _, s := range shares {
		ids = append(ids, s.DeviceID)
	}
	devs, _ := database.FindDevicesByIDs(ids)
	byID := map[uint]models.Device{}
	for _, d := range devs {
		byID[d.ID] = d
	}

	owned, received := []ShareView{}, []ShareView{}
	for _, s := range shares {
		var rules []types.PortRule
		_ = json.Unmarshal([]byte(s.Rules), &rules)
		d := byID[s.DeviceID]
		v := ShareView{ID: s.ID, DeviceName: d.Name, DeviceIP: d.AssignedIP, Ports: FormatPortRules(rules)}
		if s.ExpiresAt != nil {
			v.ExpiresAt = *s.ExpiresAt
		}
		if s.OwnerUserID == uid {
			if g, err := database.FindUserByID(s.GranteeUserID); err == nil {
				v.GranteeEmail = g.Email
			}
			owned = append(owned, v)
		} else {
			if o, err := database.FindUserByID(s.OwnerUserID); err == nil {
				v.OwnerEmail = o.Email
			}
			received = append(received, v)
		}
	}
	return c.JSON(fiber.Map{"owned": owned, "received": received})
}

// DeleteShare: DELETE /api/shares/:id. The owner can revoke; the grantee can decline.
func DeleteShare(c *fiber.Ctx) error {
	uid, ok := userIDFrom(c)
	if !ok {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "Could not get user ID from token"})
	}
	id, err := strconv.ParseUint(c.Params("id"), 10, 32)
	if err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "bad share id"})
	}
	s, err := database.FindShare(uint(id))
	if err != nil || (s.OwnerUserID != uid && s.GranteeUserID != uid) {
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "share not found"})
	}
	if err := database.DeleteShare(s.ID); err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "could not delete share"})
	}
	return c.JSON(fiber.Map{"message": "share removed"})
}
