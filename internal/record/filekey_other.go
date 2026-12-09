//go:build !linux

package record

import "os"

// KeyOf returns the identity of a file on disk. Other systems than Linux
// have none here: a reader finds its file again by name and content.
func KeyOf(info os.FileInfo) FileKey {
	return FileKey{}
}
