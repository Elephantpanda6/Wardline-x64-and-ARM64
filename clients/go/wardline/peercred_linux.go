//go:build linux

package wardline

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

func verifyUnixPeerUID(conn *net.UnixConn) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("failed to access raw unix socket for SO_PEERCRED: %w", err)
	}
	var (
		ucred   *syscall.Ucred
		sockErr error
	)
	ctrlErr := rawConn.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if ctrlErr != nil {
		return fmt.Errorf("SO_PEERCRED control error: %w", ctrlErr)
	}
	if sockErr != nil {
		return fmt.Errorf("SO_PEERCRED failed: %w", sockErr)
	}
	if ucred == nil {
		return fmt.Errorf("SO_PEERCRED returned nil credentials")
	}
	euid := uint32(os.Geteuid())
	if ucred.Uid != euid {
		return fmt.Errorf("unix socket peer uid %d rejected (expected %d)", ucred.Uid, euid)
	}
	return nil
}
