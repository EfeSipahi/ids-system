//go:build !linux

package main

import "os"

// lockFile does nothing where flock is not used, as the dashboard's.
func lockFile(path string) (*os.File, error) {
	return nil, nil
}

func unlockFile(f *os.File) {}
