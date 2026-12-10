package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

var (
	// guiBuild is "1" in burrow-gui.exe, the Windows build without a console.
	guiBuild  = ""
	Version   = "v1.0.0"
	GitCommit = "dev"
)

func main() {
	args := os.Args[1:]
	if guiBuild == "1" && len(args) == 0 { // double-clicked: open the window
		logWindowApp()
		args = []string{"gui"}
	}
	if len(args) == 0 {
		printUsage()
		return
	}

	cmd := args[0]
	rest := args[1:]
	if cmd == "-h" || cmd == "--help" {
		printUsage()
		return
	}
	if cmd == "--version" || cmd == "-v" {
		cmd = "version"
	}

	if cmd == "help" {
		if len(rest) == 0 {
			printUsage()
			return
		}
		if !printCommandHelp(rest[0]) {
			fmt.Fprintf(os.Stderr, "Unknown command: %s\n", rest[0])
			printUsage()
			os.Exit(1)
		}
		return
	}

	var err error
	switch cmd {
	case "gui":
		err = cmdGUI(rest)
	case "route":
		err = cmdRoute(rest)
	case "register":
		err = cmdRegister(rest)
	case "login":
		err = cmdLogin(rest)
	case "up":
		err = cmdUp(rest)
	case "status":
		err = cmdStatus(rest)
	case "peers":
		err = cmdPeers(rest)
	case "down":
		err = cmdDown(rest)
	case "logout":
		err = cmdLogout(rest)
	case "share":
		err = cmdShare(rest)
	case "shares":
		err = cmdShares(rest)
	case "unshare":
		err = cmdUnshare(rest)
	case "send":
		err = cmdSend(rest)
	case "inbox":
		err = cmdInbox(rest)
	case "clip":
		err = cmdClip(rest)
	case "bugreport":
		err = cmdBugreport(rest)
	case "version":
		err = cmdVersion(rest)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", cmd)
		if s := suggestCommand(cmd); s != "" {
			fmt.Fprintf(os.Stderr, "Did you mean:  burrow %s\n", s)
		}
		fmt.Fprintln(os.Stderr, "Try:  burrow help")
		os.Exit(1)
	}
	if err != nil {
		printError(err)
		os.Exit(1)
	}
}

func cmdVersion(_ []string) error {
	fmt.Printf("Burrow VPN  %s\n", Version)
	printKV("Commit", GitCommit)
	printKV("OS", runtime.GOOS+"/"+runtime.GOARCH)
	printKV("Go", runtime.Version())
	return nil
}

func looksLikeHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "help" {
			return true
		}
	}
	return false
}

func wantHelp(cmd string, args []string) bool {
	if looksLikeHelp(args) {
		printCommandHelp(cmd)
		return true
	}
	return false
}

func nextStepUp() string {
	return strings.TrimSpace(hint("Next, run:  " + upCommand))
}
