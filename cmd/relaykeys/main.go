// relaykeys generates the Ed25519 keypair for relay tokens.
//
//	go run ./cmd/relaykeys
//
// Put RELAY_TOKEN_KEY on the CONTROL server only (it can mint tokens) and
// RELAY_TOKEN_PUBKEY on the RELAY (it can only verify them).
package main

import (
	"fmt"
	"os"

	"burrow/internal/relaytoken"
)

func main() {
	priv, pub, err := relaytoken.GenerateKeys()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("# control server environment (secret - keep it off the relay and out of git):")
	fmt.Printf("RELAY_TOKEN_KEY=%s\n\n", priv)
	fmt.Println("# relay environment (public - safe to store anywhere):")
	fmt.Printf("RELAY_TOKEN_PUBKEY=%s\n", pub)
}
