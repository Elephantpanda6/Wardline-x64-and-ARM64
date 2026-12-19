//go:build unix && !linux

package wardline

import "net"

func verifyUnixPeerUID(_ *net.UnixConn) error {
	// Socket path ownership (stat.Uid == os.Geteuid()) and owner-only mode
	// (0o077 == 0) were already verified via os.Lstat before dialing.
	return nil
}
