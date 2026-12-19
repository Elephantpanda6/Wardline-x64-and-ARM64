//go:build windows

package wardline

import (
	"fmt"
	"os"
	"time"
)

func DefaultPipeName() string {
	return `\\.\pipe\wardline_guard`
}

func ValidatePipeName(name string) error {
	return validateWindowsPipeName(name)
}

func (c *Client) sendIPCFrame(frame []byte) (*GuardResponse, error) {
	timeout := c.effectiveTimeout()
	deadline := time.Now().Add(timeout)

	var (
		fh      *os.File
		openErr error
	)
	for attempt := 0; attempt <= pipeBusyMaxRetries; attempt++ {
		fh, openErr = os.OpenFile(c.PipeName, os.O_RDWR, 0)
		if openErr == nil {
			break
		}
		if isPipeBusyError(openErr) && attempt < pipeBusyMaxRetries {
			rem := time.Until(deadline)
			if rem <= 0 {
				return nil, fmt.Errorf("named pipe %q busy timed out after %s: %w", c.PipeName, timeout, openErr)
			}
			wait := pipeBusyBackoff(attempt)
			if wait > rem {
				wait = rem
			}
			time.Sleep(wait)
			continue
		}
		return nil, openErr
	}
	if fh == nil {
		return nil, openErr
	}
	defer fh.Close()
	if _, err := fh.Write(frame); err != nil {
		return nil, err
	}
	return DecodeIPCFrame(fh)
}
