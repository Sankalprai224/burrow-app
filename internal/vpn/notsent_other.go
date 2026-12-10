//go:build !linux

package vpn

import "net"

// limitUnsent is a no-op where TCP_NOTSENT_LOWAT is unavailable (e.g. Windows).
func limitUnsent(*net.TCPConn, int) {}
