//go:build unix

package vault

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func platformLock(f *os.File, exclusive bool) error {
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return errors.New("vault is locked by another process")
		}
		return fmt.Errorf("lock vault: %w", err)
	}
	return nil
}

func platformUnlock(f *os.File) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		return fmt.Errorf("unlock vault: %w", err)
	}
	return nil
}
