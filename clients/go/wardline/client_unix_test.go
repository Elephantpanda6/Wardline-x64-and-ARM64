//go:build unix

package wardline

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUnixDefaultPipeNameXDGAndFallback(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/12345")
	if got := DefaultPipeName(); got != "/run/user/12345/wardline/guard.sock" {
		t.Fatalf("expected XDG_RUNTIME_DIR path, got %q", got)
	}

	wantFallback := fmt.Sprintf("/tmp/wardline-%d/guard.sock", os.Geteuid())

	t.Setenv("XDG_RUNTIME_DIR", "relative/runtime/dir")
	if got := DefaultPipeName(); got != wantFallback {
		t.Fatalf("expected relative XDG_RUNTIME_DIR to fall back to %q, got %q", wantFallback, got)
	}

	t.Setenv("XDG_RUNTIME_DIR", "")
	if got := DefaultPipeName(); got != wantFallback {
		t.Fatalf("expected empty XDG_RUNTIME_DIR to fall back to %q, got %q", wantFallback, got)
	}
}

func TestUnixSocketVerificationAndTimeout(t *testing.T) {
	// Keep path short so macOS/BSD sun_path (~104 bytes) limits are never exceeded.
	dir, err := os.MkdirTemp("/tmp", "wl-go-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod dir failed: %v", err)
	}

	sockPath := filepath.Join(dir, "guard.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("Listen unix failed: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatalf("Chmod socket failed: %v", err)
	}

	// 1. Valid 0o600 socket owned by current EUID succeeds (and passes SO_PEERCRED on Linux).
	srvErr := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			srvErr <- acceptErr
			return
		}
		defer conn.Close()
		var hdr [4]byte
		if _, rErr := io.ReadFull(conn, hdr[:]); rErr != nil {
			srvErr <- rErr
			return
		}
		n := binary.LittleEndian.Uint32(hdr[:])
		reqBody := make([]byte, n)
		if _, rErr := io.ReadFull(conn, reqBody); rErr != nil {
			srvErr <- rErr
			return
		}
		respFrame, eErr := EncodeIPCFrame(&GuardResponse{
			Status:  "ok",
			Payload: map[string]any{"pong": true},
		})
		if eErr != nil {
			srvErr <- eErr
			return
		}
		_, wErr := conn.Write(respFrame)
		srvErr <- wErr
	}()

	client := NewClient("wardline", sockPath)
	resp, err := client.Health()
	if err != nil {
		t.Fatalf("Health against valid 0o600 unix socket failed: %v", err)
	}
	if resp.Status != "ok" {
		t.Fatalf("expected ok status, got %q", resp.Status)
	}
	if sErr := <-srvErr; sErr != nil {
		t.Fatalf("mock unix server error: %v", sErr)
	}

	// 2. Group/world-accessible socket (0o644) must be rejected before connecting.
	if err := os.Chmod(sockPath, 0o644); err != nil {
		t.Fatalf("Chmod 0644 failed: %v", err)
	}
	if _, err := client.Health(); err == nil || !strings.Contains(err.Error(), "insecure unix socket permissions") {
		t.Fatalf("expected insecure socket permissions error, got %v", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatalf("restore Chmod 0600 failed: %v", err)
	}

	// 3. Symlink to a valid socket must be rejected.
	symPath := filepath.Join(dir, "link.sock")
	if err := os.Symlink(sockPath, symPath); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}
	if _, err := NewClient("wardline", symPath).Health(); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	// 4. Regular file at socket path must be rejected without modifying it.
	regPath := filepath.Join(dir, "regular.txt")
	if err := os.WriteFile(regPath, []byte("precious"), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if _, err := NewClient("wardline", regPath).Health(); err == nil || !strings.Contains(err.Error(), "non-socket") {
		t.Fatalf("expected non-socket rejection, got %v", err)
	}
	gotContent, err := os.ReadFile(regPath)
	if err != nil || string(gotContent) != "precious" {
		t.Fatalf("regular file was unexpectedly altered: content=%q err=%v", string(gotContent), err)
	}

	// 5. Windows-style \\ path on Unix must never fall through to os.OpenFile.
	winStyle := `\\.\pipe\wardline_must_not_open`
	if _, err := NewClient("wardline", winStyle).Health(); err == nil {
		t.Fatalf("expected Windows pipe path %q to fail on Unix", winStyle)
	}
	if _, statErr := os.Stat(winStyle); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Windows pipe path must not exist as a file on Unix, statErr=%v", statErr)
	}

	// 6. Client.Timeout bounds stalled unix server reads.
	stopStall := make(chan struct{})
	stallDone := make(chan struct{})
	go func() {
		defer close(stallDone)
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		select {
		case <-stopStall:
		case <-time.After(5 * time.Second):
		}
	}()

	timeoutClient := NewClient("wardline", sockPath)
	timeoutClient.Timeout = 120 * time.Millisecond
	start := time.Now()
	_, err = timeoutClient.Health()
	elapsed := time.Since(start)
	close(stopStall)
	<-stallDone
	if err == nil {
		t.Fatal("expected stalled unix server to trigger timeout error")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected timeout net.Error, got %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("timeout took unexpectedly long: %v", elapsed)
	}
}
