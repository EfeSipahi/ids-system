//go:build linux

package record

import (
	"os"
	"syscall"
)

// KeyOf returns the identity of a file on disk: its device and inode.
func KeyOf(info os.FileInfo) FileKey {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return FileKey{Dev: uint64(st.Dev), Ino: st.Ino}
	}
	return FileKey{}
}
