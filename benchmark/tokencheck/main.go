// tokencheck proves the whole token chain against a real deployment: it asks the
// control server for this device's relay token, then connects to the relay with
// ONLY that token (no shared key). It uses the device key and login in ~/.burrow.
//
//	go run ./benchmark/tokencheck            # tries the UDP relay path
//	BURROW_UDP_RELAY=0 go run ./benchmark/tokencheck   # WebSocket relay path
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"burrow/internal/relaytoken"
	"burrow/internal/vpn"
)

func main() {
	h, _ := os.UserHomeDir()
	dir := filepath.Join(h, ".burrow")
	read := func(n string) string { b, _ := os.ReadFile(filepath.Join(dir, n)); return strings.TrimSpace(string(b)) }
	var cfg struct {
		Control string `json:"control_server"`
		Relay   string `json:"relay_url"`
	}
	json.Unmarshal([]byte(read("config.json")), &cfg)
	priv, err := wgtypes.ParseKey(read("wg.key"))
	if err != nil {
		// no key yet (e.g. a scratch HOME): make one. It registers as a NEW device.
		priv, _ = wgtypes.GeneratePrivateKey()
		os.WriteFile(filepath.Join(dir, "wg.key"), []byte(priv.String()), 0600)
		fmt.Println("(generated a fresh device key in", dir+")")
	}
	pub := priv.PublicKey()

	body, _ := json.Marshal(map[string]string{"public_key": pub.String()})
	req, _ := http.NewRequest("POST", strings.TrimSuffix(cfg.Control, "/")+"/api/devices/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+read("token"))
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		fmt.Println("FAIL: control server:", err)
		os.Exit(1)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var reg struct {
		Message string `json:"message"`
		Token   string `json:"relay_token"`
		Error   string `json:"error"`
	}
	json.Unmarshal(raw, &reg)
	fmt.Printf("control server: HTTP %d, %q\n", resp.StatusCode, reg.Message+reg.Error)
	if reg.Token == "" {
		fmt.Println("RESULT: the control server issued NO relay token")
		os.Exit(1)
	}
	tok, err := relaytoken.Decode(reg.Token)
	if err != nil || !bytes.Equal(tok[1:33], pub[:]) {
		fmt.Println("RESULT: token malformed or bound to a different key")
		os.Exit(1)
	}
	fmt.Println("token issued: 105 bytes, bound to this device's key, no shared secret involved")

	u, _ := url.Parse(cfg.Relay)
	u.RawQuery = "" // deliberately drop ?auth=: only the token may authenticate
	b, err := vpn.NewHybridBind(0, u.String(), hex.EncodeToString(pub[:]), vpn.WithRelayToken(reg.Token))
	if err != nil {
		fmt.Println("FAIL:", err)
		os.Exit(1)
	}
	defer b.Shutdown()
	want := "UDP Relay"
	if os.Getenv("BURROW_UDP_RELAY") == "0" {
		want = "WebSocket Relay"
	}
	for i := 0; i < 40; i++ {
		if b.RelayConnected() && b.RelayMode() == want {
			fmt.Printf("RESULT: OK - the relay accepted the token (%s), URL had no key\n", want)
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	fmt.Printf("RESULT: relay did NOT accept the token within 10 s (mode=%s connected=%v)\n", b.RelayMode(), b.RelayConnected())
	os.Exit(1)
}
