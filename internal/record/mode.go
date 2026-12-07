package record

import (
	"errors"
	"os"
	"path/filepath"
)

// fileMode is the permission of a file made in the record folder dir. The
// files follow the folder: by default only the owner may read them, as
// records contain IP addresses and parts of requests; a folder its group
// may read, or read and write, gives the group the same on every file.
// An installed IDS makes its folder so (2770), as both ids-live and the
// dashboard write it (choice 4 of docs/install/development-plan-install.md);
// a folder a run makes is 0700, so its files stay 0600.
func fileMode(dir string) os.FileMode {
	mode := os.FileMode(0o600)
	info, err := os.Stat(dir)
	if err != nil {
		return mode
	}
	return mode | info.Mode().Perm()&0o060
}

// openFile opens path with flag, making it with the folder's fileMode when
// it does not exist, whatever the process's umask.
func openFile(path string, flag int) (*os.File, error) {
	mode := fileMode(filepath.Dir(path))
	f, err := os.OpenFile(path, flag|os.O_CREATE|os.O_EXCL, mode)
	switch {
	case err == nil:
		if mode != 0o600 {
			// The umask may have taken the group's bits.
			if err := f.Chmod(mode); err != nil {
				f.Close()
				return nil, err
			}
		}
		return f, nil
	case errors.Is(err, os.ErrExist) && flag&os.O_EXCL == 0:
		return os.OpenFile(path, flag&^os.O_CREATE, 0)
	}
	return nil, err
}

// writeFile writes data to path, which is made or replaced with the
// folder's fileMode.
func writeFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if mode := fileMode(filepath.Dir(path)); mode != 0o600 {
		err = f.Chmod(mode)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
