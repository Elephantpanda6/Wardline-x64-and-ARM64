//go:build unix

package wardline

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func DefaultPipeName() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" &&
		!strings.ContainsRune(xdg, 0) &&
		filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "wardline", "guard.sock")
	}
	return fmt.Sprintf("/tmp/wardline-%d/guard.sock", os.Geteuid())
}

func ValidatePipeName(name string) error {
	return validateUnixPipeName(name)
}

func verifyUnixSocketPath(pipeName string) error {
	fi, err := os.Lstat(pipeName)
	if err != nil {
		return err
	}
	mode := fi.Mode()
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink at unix socket path %q", pipeName)
	}
	if mode&os.ModeSocket == 0 {
		return fmt.Errorf("refusing non-socket path %q (mode %s)", pipeName, mode)
	}
	if mode.Perm()&0o077 != 0 {
		return fmt.Errorf(
			"refusing insecure unix socket permissions %04o on %q (must be owner-only)",
			mode.Perm(),
			pipeName,
		)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("unable to verify owner of unix socket %q", pipeName)
	}
	euid := uint32(os.Geteuid())
	if st.Uid != euid {
		return fmt.Errorf("unix socket %q owned by uid %d (expected %d)", pipeName, st.Uid, euid)
	}
	return nil
}

func isUnixConnectRetryable(err error) bool {
	return errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) ||
		errors.Is(err, syscall.EINTR)
}

func (c *Client) sendIPCFrame(frame []byte) (*GuardResponse, error) {
	if err := verifyUnixSocketPath(c.PipeName); err != nil {
		return nil, err
	}
	timeout := c.effectiveTimeout()
	deadline := time.Now().Add(timeout)

	var (
		conn    net.Conn
		dialErr error
	)
	for attempt := 0; attempt <= pipeBusyMaxRetries; attempt++ {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("unix socket %q dial timed out after %s", c.PipeName, timeout)
		}
		conn, dialErr = net.DialTimeout("unix", c.PipeName, remaining)
		if dialErr == nil {
			break
		}
		if isUnixConnectRetryable(dialErr) && attempt < pipeBusyMaxRetries {
			rem := time.Until(deadline)
			if rem <= 0 {
				return nil, fmt.Errorf("unix socket %q dial timed out after %s: %w", c.PipeName, timeout, dialErr)
			}
			wait := pipeBusyBackoff(attempt)
			if wait > rem {
				wait = rem
			}
			time.Sleep(wait)
			continue
		}
		return nil, dialErr
	}
	if conn == nil {
		return nil, dialErr
	}
	defer conn.Close()

	if unixConn, ok := conn.(*net.UnixConn); ok {
		if err := verifyUnixPeerUID(unixConn); err != nil {
			return nil, err
		}
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	return DecodeIPCFrame(conn)
}
