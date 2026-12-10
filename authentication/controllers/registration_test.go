package controllers

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
)

func TestClosedRegistrationIsRefused(t *testing.T) {
	t.Setenv("REGISTRATION", "closed")
	app := fiber.New()
	app.Post("/api/register", Register)
	req := httptest.NewRequest("POST", "/api/register", strings.NewReader(`{"email":"a@x.test","password":"p"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req) // no database: it must be refused before touching one
	if err != nil || resp.StatusCode != fiber.StatusForbidden {
		t.Fatalf("got %v %v", resp, err)
	}
	t.Setenv("REGISTRATION", "")
	if registrationClosed() {
		t.Error("registration should be open by default")
	}
}
