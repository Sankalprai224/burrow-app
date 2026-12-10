package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/joho/godotenv"
)

func parseServerFlags(name string, args []string) (server, relay string, err error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		printCommandHelp(name)
	}
	serverFlag := fs.String("server", "", "Control plane URL")
	relayFlag := fs.String("relay", "", "Relay WebSocket URL")
	if err := fs.Parse(args); err != nil {
		return "", "", err
	}
	cfg := loadConfig()
	server = firstNonEmpty(*serverFlag, cfg.ControlServer, os.Getenv("WG_CONTROL_SERVER"), DefaultControlServer)
	relay = firstNonEmpty(*relayFlag, cfg.RelayURL, os.Getenv("RELAY_URL"), DefaultRelayURL)
	server = preferHTTPS(strings.TrimSuffix(server, "/"))
	if server == "" || relay == "" {
		return "", "", errNoServer
	}
	return server, relay, nil
}

func cmdLogin(args []string) error {
	if wantHelp("login", args) {
		return nil
	}
	_ = godotenv.Load(".env")

	server, relay, err := parseServerFlags("login", args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	fmt.Println("Burrow VPN login")
	rule()
	fmt.Printf("Server: %s\n", server)
	fmt.Println()

	in := bufio.NewReader(os.Stdin)
	email, err := readLine(in, "Email: ")
	if err != nil {
		return err
	}
	if email == "" {
		return fmt.Errorf("email is required")
	}

	password, err := readPassword("Password: ")
	if err != nil {
		return err
	}
	if password == "" {
		return fmt.Errorf("password is required")
	}

	token, err := loginToServer(server, email, password)
	if err != nil {
		return fmt.Errorf("login failed: %w%s", err, hint("Check email/password, or run:  burrow register"))
	}
	if err := saveTokens(token); err != nil {
		return fmt.Errorf("could not save login: %w", err)
	}

	cfg := loadConfig()
	cfg.ControlServer = server
	if relay != "" {
		cfg.RelayURL = relay
	}
	if err := saveConfig(cfg); err != nil {
		return fmt.Errorf("could not save config: %w", err)
	}

	fmt.Println()
	fmt.Println("Signed in.")
	fmt.Println(nextStepUp())
	return nil
}

func cmdRegister(args []string) error {
	if wantHelp("register", args) {
		return nil
	}
	_ = godotenv.Load(".env")

	server, relay, err := parseServerFlags("register", args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	fmt.Println("Burrow VPN create account")
	rule()
	fmt.Printf("Server: %s\n", server)
	fmt.Println()

	in := bufio.NewReader(os.Stdin)
	name, err := readLine(in, "Name: ")
	if err != nil {
		return err
	}
	if name == "" {
		return fmt.Errorf("name is required")
	}

	email, err := readLine(in, "Email: ")
	if err != nil {
		return err
	}
	if email == "" {
		return fmt.Errorf("email is required")
	}

	password, err := readPassword("Password: ")
	if err != nil {
		return err
	}
	if password == "" {
		return fmt.Errorf("password is required")
	}
	confirm, err := readPassword("Confirm password: ")
	if err != nil {
		return err
	}
	if password != confirm {
		return fmt.Errorf("passwords do not match")
	}

	if err := registerUserOnServer(server, name, email, password); err != nil {
		return fmt.Errorf("could not create account: %w%s", err, hint("If this email is already used, run:  burrow login"))
	}

	token, err := loginToServer(server, email, password)
	if err != nil {
		return fmt.Errorf("account created but sign-in failed: %w%s", err, hint("Try:  burrow login"))
	}
	if err := saveTokens(token); err != nil {
		return fmt.Errorf("could not save login: %w", err)
	}

	cfg := loadConfig()
	cfg.ControlServer = server
	if relay != "" {
		cfg.RelayURL = relay
	}
	if err := saveConfig(cfg); err != nil {
		return fmt.Errorf("could not save config: %w", err)
	}

	fmt.Println()
	fmt.Printf("Account created. Signed in as %s.\n", email)
	fmt.Println(nextStepUp())
	return nil
}

func registerUserOnServer(serverUrl, name, email, password string) error {
	payload, err := json.Marshal(map[string]string{
		"name":     name,
		"email":    email,
		"password": password,
	})
	if err != nil {
		return err
	}

	resp, err := http.Post(serverUrl+"/api/register", "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		var errMap map[string]interface{}
		if json.NewDecoder(resp.Body).Decode(&errMap) == nil {
			if errMsg, ok := errMap["error"].(string); ok && errMsg != "" {
				return fmt.Errorf("%s", errMsg)
			}
		}
		return fmt.Errorf("server returned %s", resp.Status)
	}
	return nil
}

func cmdLogout(args []string) error {
	if wantHelp("logout", args) {
		return nil
	}
	key := keyPath() // named after the account, so look before signing out
	if err := endSession(loadConfig().ControlServer); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not revoke the login on the server: %v\n", err)
	}

	if _, err := os.Stat(key); err == nil {
		fmt.Print("Also delete this device's VPN key? [y/N]: ")
		in := bufio.NewReader(os.Stdin)
		line, _ := in.ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == "y" || ans == "yes" {
			_ = os.Remove(key)
			fmt.Println("Signed out. VPN key deleted.")
			return nil
		}
	}

	fmt.Println("Signed out. Run 'burrow login' to sign in again.")
	return nil
}
