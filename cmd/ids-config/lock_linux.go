//go:build linux

package main

import (
	"os"
	"syscall"
)

// lockFile waits for, then holds, an exclusive lock on path: the lock the
// dashboard holds while it writes the configuration (lockPath in
// internal/dashboard/control.go).
func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func unlockFile(f *os.File) {
	if f != nil {
		f.Close()
	}
}
