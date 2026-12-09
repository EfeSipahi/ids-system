package record

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
)

// MaxLine is the longest line a reader takes. The writer's limits keep a
// record far below it, even with full_requests.
const MaxLine = 4 << 20

// Follower reads the record files of a folder as they grow, by the rules
// for readers (docs/records/records-format.md, section 2): only complete
// lines, a file renamed by a rotation followed by its identity, a deleted
// file forgotten. The dashboard and ids-alerts read the files through it.
// It is not safe for use by several goroutines at once.
type Follower struct {
	dir   string
	files []*FollowedFile // oldest first; the current file is last
}

// FollowedFile is one record file and how far it has been read.
type FollowedFile struct {
	// Name is the file's name now: the current file becomes a rotated
	// one when it is renamed.
	Name string
	// Info is what the file was the last time it was looked at; its
	// identity tells a renamed file from a new one.
	Info os.FileInfo
	// Offset is the first byte not read yet.
	Offset int64
}

// NewFollower returns a follower of the record files of dir that has read
// nothing yet.
func NewFollower(dir string) *Follower {
	return &Follower{dir: dir}
}

// Files returns the files known after the last Poll, oldest first and the
// current file last.
func (f *Follower) Files() []*FollowedFile {
	return f.files
}

// Poll reads what was added to the files since the last call. It calls
// line for each complete line, in the order of the files, with the file,
// the offset where the line starts and the line with its newline; b is nil
// for a line longer than MaxLine, which a reader counts as one it can't
// read. A last line without its newline is still being written: it is read
// on a later call. Before a file's lines can be given again, forget is
// called for it: when the file was deleted, and when it is shorter than
// what was read, so it is not the same file any more and is read again
// from its start.
func (f *Follower) Poll(forget func(*FollowedFile), line func(file *FollowedFile, offset int64, b []byte)) error {
	return f.PollUntil(forget, func(ff *FollowedFile, offset int64, b []byte) bool {
		line(ff, offset, b)
		return true
	})
}

// PollUntil is Poll, but stops when line returns false: that line is not
// counted as read, and the next call gives it again. A reader that sends
// what it reads uses it to hold one batch at a time.
func (f *Follower) PollUntil(forget func(*FollowedFile), line func(file *FollowedFile, offset int64, b []byte) bool) error {
	if err := f.list(forget); err != nil {
		return err
	}
	for _, ff := range f.files {
		more, err := f.read(ff, forget, line)
		if err != nil || !more {
			return err
		}
	}
	return nil
}

// Start sets where each file is read from before the first Poll: offset
// returns the offset to start at, for a file by its name and what it is
// now. A reader that keeps its place on disk starts there; one that starts
// at the end gives EndOfLines.
func (f *Follower) Start(forget func(*FollowedFile), offset func(name string, info os.FileInfo) (int64, error)) error {
	if err := f.list(forget); err != nil {
		return err
	}
	for _, ff := range f.files {
		o, err := offset(ff.Name, ff.Info)
		if err != nil {
			return err
		}
		ff.Offset = o
	}
	return nil
}

// list finds the files: a known file under its new name, a new file with
// nothing read yet, a deleted file forgotten. The files are kept oldest
// first, the current file last.
func (f *Follower) list(forget func(*FollowedFile)) error {
	rotated, err := RotatedFiles(f.dir)
	if err != nil {
		return err
	}
	names := append(rotated, CurrentFile)
	infos := map[string]os.FileInfo{}
	for _, name := range names {
		info, err := os.Stat(filepath.Join(f.dir, name))
		if err == nil {
			infos[name] = info
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	// A known file may now have another name: the current file becomes a
	// rotated one. The same file on disk keeps its read position.
	var kept []*FollowedFile
	for _, ff := range f.files {
		found := ""
		for name, info := range infos {
			if os.SameFile(ff.Info, info) {
				found = name
				break
			}
		}
		if found == "" {
			forget(ff)
			continue
		}
		ff.Name = found
		ff.Info = infos[found]
		kept = append(kept, ff)
	}
	f.files = kept

	for _, name := range names {
		if info, ok := infos[name]; ok && f.file(name) == nil {
			f.files = append(f.files, &FollowedFile{Name: name, Info: info})
		}
	}
	sort.SliceStable(f.files, func(i, j int) bool { return fileOrder(f.files[i].Name) < fileOrder(f.files[j].Name) })
	return nil
}

// EndOfLines returns the offset after the last complete line of a file: a
// reader that starts there reads only what is written later, and doesn't
// start in the middle of a line being written.
func EndOfLines(path string) (int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	end := info.Size()
	buf := make([]byte, 64<<10)
	for end > 0 {
		n := int64(len(buf))
		if n > end {
			n = end
		}
		if _, err := file.ReadAt(buf[:n], end-n); err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			return end - n + int64(i) + 1, nil
		}
		end -= n
	}
	return 0, nil
}

// fileOrder sorts rotated files by name, which holds their time, and the
// current file last.
func fileOrder(name string) string {
	if name == CurrentFile {
		return "\xff"
	}
	return name
}

func (f *Follower) file(name string) *FollowedFile {
	for _, ff := range f.files {
		if ff.Name == name {
			return ff
		}
	}
	return nil
}

// read reads the complete lines of ff after its offset. It returns false
// when line asked to stop.
func (f *Follower) read(ff *FollowedFile, forget func(*FollowedFile), line func(*FollowedFile, int64, []byte) bool) (bool, error) {
	file, err := os.Open(filepath.Join(f.dir, ff.Name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, err
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil && info.Size() < ff.Offset {
		// The file is shorter than what was read: it is not the same file
		// any more. Read it again from the start.
		forget(ff)
		ff.Offset = 0
	}
	if _, err := file.Seek(ff.Offset, io.SeekStart); err != nil {
		return false, err
	}
	r := bufio.NewReaderSize(file, 64<<10)
	for {
		b, err := r.ReadBytes('\n')
		if err != nil {
			// io.EOF: nothing more, or a last line without its newline.
			if errors.Is(err, io.EOF) {
				return true, nil
			}
			return false, err
		}
		given := b
		if len(b) > MaxLine {
			given = nil
		}
		if !line(ff, ff.Offset, given) {
			return false, nil
		}
		ff.Offset += int64(len(b))
	}
}

// FileKey identifies a file on disk, so a reader that kept its place finds
// the file again after a restart, also when a rotation renamed it. A zero
// key is unknown.
type FileKey struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
}

// IsZero reports whether the key is unknown.
func (k FileKey) IsZero() bool { return k == FileKey{} }
