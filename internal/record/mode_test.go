package record

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Files follow their folder (choice 4 of
// docs/install/development-plan-install.md): a folder of 0700, as a run
// makes it, keeps them to the owner; a folder its group may write, as an
// installed IDS makes it (2770), gives the group read and write on every
// file, also under a umask that would take the group's bits, after a
// rotation and after a rewrite; a folder the group may only read gives it
// read.
func TestFilesFollowTheirFolder(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)

	for _, tt := range []struct {
		folder, file os.FileMode
	}{
		{0o700, 0o600},
		{0o770 | os.ModeSetgid, 0o660},
		{0o750, 0o640},
	} {
		dir := filepath.Join(t.TempDir(), "records")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Chmod, as Mkdir's mode is cut by the umask and can't set setgid.
		if err := os.Chmod(dir, tt.folder); err != nil {
			t.Fatal(err)
		}
		r, err := Open(Config{Dir: dir}, testEngine, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Close()
		check := func(when string) {
			t.Helper()
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				info, err := e.Info()
				if err != nil {
					t.Fatal(err)
				}
				if got := info.Mode().Perm(); got != tt.file {
					t.Errorf("folder %v, %s: %s has %v, want %v", tt.folder, when, e.Name(), got, tt.file)
				}
			}
		}
		check("after a run")
		for _, name := range []string{CurrentFile, KeyFile, LockFile} {
			if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
				t.Errorf("folder %v: %v", tt.folder, err)
			}
		}

		c := &clock{t: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
		w, err := openWriter(dir, 300, 5, c.now)
		if err != nil {
			t.Fatal(err)
		}
		w.setHeader(map[string]string{"type": "start", "run": "a"})
		for i := range 10 {
			c.add(time.Second)
			if err := w.write(map[string]any{"type": "request", "run": "a", "n": i, "pad": strings.Repeat("x", 50)}); err != nil {
				t.Fatal(err)
			}
		}
		w.close()
		if rotated, _ := RotatedFiles(dir); len(rotated) == 0 {
			t.Fatalf("folder %v: no file rotated", tt.folder)
		}
		check("after a rotation")

		// The current file is written again with fewer lines.
		if n, err := Rewrite(dir, func(l Line) bool { return l.Run == "a" && l.Type == TypeRequest }); err != nil || n == 0 {
			t.Fatalf("folder %v: %d dropped, %v", tt.folder, n, err)
		}
		check("after a rewrite")
	}
}
