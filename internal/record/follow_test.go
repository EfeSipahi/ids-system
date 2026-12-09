package record

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// followed collects what a follower gives: each line as "file:offset:text"
// and each file forgotten.
type followed struct {
	lines     []string
	forgotten []string
}

func (c *followed) poll(t *testing.T, f *Follower) {
	t.Helper()
	err := f.Poll(func(ff *FollowedFile) { c.forgotten = append(c.forgotten, ff.Name) },
		func(ff *FollowedFile, offset int64, b []byte) {
			text := "<too long>"
			if b != nil {
				text = strings.TrimSuffix(string(b), "\n")
			}
			c.lines = append(c.lines, ff.Name+":"+itoa(offset)+":"+text)
		})
	if err != nil {
		t.Fatal(err)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// TestFollowerLines: only complete lines, each once, with its offset; a
// line finished later is read then.
func TestFollowerLines(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, CurrentFile)
	appendTo(t, current, "a\nbb\nhalf")
	f := NewFollower(dir)
	var c followed
	c.poll(t, f)
	if want := []string{"records.jsonl:0:a", "records.jsonl:2:bb"}; !reflect.DeepEqual(c.lines, want) {
		t.Fatalf("first poll: %q, want %q", c.lines, want)
	}
	c.poll(t, f)
	if len(c.lines) != 2 {
		t.Fatalf("a poll with nothing new gave %q", c.lines[2:])
	}
	appendTo(t, current, " done\nc\n")
	c.poll(t, f)
	if want := []string{"records.jsonl:5:half done", "records.jsonl:15:c"}; !reflect.DeepEqual(c.lines[2:], want) {
		t.Fatalf("after the line was finished: %q, want %q", c.lines[2:], want)
	}
	if len(c.forgotten) != 0 {
		t.Errorf("forgotten %q", c.forgotten)
	}
}

// TestFollowerRotation: the current file renamed by a rotation keeps its
// place under its new name, and the new current file is read from its
// start; the files are listed oldest first.
func TestFollowerRotation(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, CurrentFile)
	appendTo(t, current, "a\n")
	f := NewFollower(dir)
	var c followed
	c.poll(t, f)

	appendTo(t, current, "b\n") // written before the rotation, not read yet
	rotated := RotatedPrefix + "20261208T120000.000000000Z.jsonl"
	if err := os.Rename(current, filepath.Join(dir, rotated)); err != nil {
		t.Fatal(err)
	}
	appendTo(t, current, "c\n")
	c.poll(t, f)
	if want := []string{"records.jsonl:0:a", rotated + ":2:b", "records.jsonl:0:c"}; !reflect.DeepEqual(c.lines, want) {
		t.Fatalf("lines %q, want %q", c.lines, want)
	}
	var names []string
	for _, ff := range f.Files() {
		names = append(names, ff.Name)
	}
	if want := []string{rotated, CurrentFile}; !reflect.DeepEqual(names, want) {
		t.Errorf("files %q, want %q", names, want)
	}
	if len(c.forgotten) != 0 {
		t.Errorf("forgotten %q", c.forgotten)
	}
}

// TestFollowerDeletedAndRewritten: a deleted file is forgotten; a file
// written again under the same name (as Rewrite does) is forgotten and read
// again from its start, and so is one that became shorter in place.
func TestFollowerDeletedAndRewritten(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, CurrentFile)
	rotated := filepath.Join(dir, RotatedPrefix+"20261208T120000.000000000Z.jsonl")
	appendTo(t, rotated, "old\n")
	appendTo(t, current, "a\nb\n")
	f := NewFollower(dir)
	var c followed
	c.poll(t, f)

	if err := os.Remove(rotated); err != nil {
		t.Fatal(err)
	}
	// Written again: a new file renamed over the current one.
	tmp := current + ".rewrite"
	appendTo(t, tmp, "b\n")
	if err := os.Rename(tmp, current); err != nil {
		t.Fatal(err)
	}
	c.poll(t, f)
	if want := []string{filepath.Base(rotated), CurrentFile}; !reflect.DeepEqual(c.forgotten, want) {
		t.Errorf("forgotten %q, want %q", c.forgotten, want)
	}
	if want := "records.jsonl:0:b"; c.lines[len(c.lines)-1] != want {
		t.Errorf("last line %q, want %q", c.lines[len(c.lines)-1], want)
	}

	// Shorter in place: the same file, cut below what was read.
	appendTo(t, current, "cc\n")
	c.poll(t, f)
	if err := os.Truncate(current, 0); err != nil {
		t.Fatal(err)
	}
	appendTo(t, current, "z\n")
	c.forgotten = nil
	c.poll(t, f)
	if want := []string{CurrentFile}; !reflect.DeepEqual(c.forgotten, want) {
		t.Errorf("after the file was cut: forgotten %q, want %q", c.forgotten, want)
	}
	if want := "records.jsonl:0:z"; c.lines[len(c.lines)-1] != want {
		t.Errorf("after the file was cut: last line %q, want %q", c.lines[len(c.lines)-1], want)
	}
}

// TestFollowerTooLong: a line longer than MaxLine is given as nil, and the
// next line is read as usual.
func TestFollowerTooLong(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, CurrentFile)
	appendTo(t, current, strings.Repeat("x", MaxLine+1)+"\nnext\n")
	var c followed
	c.poll(t, NewFollower(dir))
	if want := []string{"records.jsonl:0:<too long>", "records.jsonl:" + itoa(MaxLine+2) + ":next"}; !reflect.DeepEqual(c.lines, want) {
		t.Fatalf("lines %q, want %q", c.lines, want)
	}
}

// TestFollowerStart: a reader that starts at a place reads only what is
// after it; EndOfLines leaves a line being written to be read whole; a
// reader stopped by PollUntil gets the same line again.
func TestFollowerStart(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, CurrentFile)
	appendTo(t, current, "a\nb\nhal")
	end, err := EndOfLines(current)
	if err != nil || end != 4 {
		t.Fatalf("EndOfLines = %d, %v", end, err)
	}
	key := FileKey{}
	f := NewFollower(dir)
	err = f.Start(func(*FollowedFile) {}, func(name string, info os.FileInfo) (int64, error) {
		key = KeyOf(info)
		return EndOfLines(filepath.Join(dir, name))
	})
	if err != nil {
		t.Fatal(err)
	}
	if key.IsZero() {
		t.Error("no file key on this system")
	}
	appendTo(t, current, "f\nc\nd\n")
	var got []string
	stopAt := "c\n"
	err = f.PollUntil(func(*FollowedFile) {}, func(_ *FollowedFile, _ int64, b []byte) bool {
		if string(b) == stopAt {
			return false
		}
		got = append(got, strings.TrimSuffix(string(b), "\n"))
		return true
	})
	if err != nil || !reflect.DeepEqual(got, []string{"half"}) {
		t.Fatalf("until c: %q, %v", got, err)
	}
	stopAt = ""
	var c followed
	c.poll(t, f)
	if want := []string{"records.jsonl:9:c", "records.jsonl:11:d"}; !reflect.DeepEqual(c.lines, want) {
		t.Fatalf("after: %q, want %q", c.lines, want)
	}
}
