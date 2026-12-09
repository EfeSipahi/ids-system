package alerts

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/EfeSipahi/ids-system/internal/record"
)

// position is one line of a record file: where it starts and ends, and
// its checksum.
type position struct {
	file       *record.FollowedFile
	start, end int64
	sum        string
}

// item is one alert of a live run read from the files.
type item struct {
	rec *record.Request
	pos position
}

// The way back after a rewrite (section 9 of the plan): a record more than
// margin older than the last alert handled is passed over, and the ids of
// the alerts handled within margin of it are kept, at most recentFor and
// maxRecent of them.
const (
	margin    = time.Minute
	recentFor = 10 * time.Minute
	maxRecent = 20000
)

// lineSum is the checksum of a line kept in a place.
func lineSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// reader reads the alerts of live runs from a destination's place on. It
// is not safe for use by several goroutines at once.
type reader struct {
	dir    string
	follow *record.Follower
	kinds  map[string]string // run → input kind, from the start records
	// recent are the alerts handled lately: one among them is never sent
	// again.
	recent map[string]SentID
	// lastTime is the time of the last alert handled. While recovering,
	// after a rewrite or when the place was not found, a record more than
	// a minute older is passed over; the first one more than a minute
	// newer ends the recovery, so a clock set back can't hide new records
	// for long.
	lastTime   time.Time
	recovering bool
	// lost is called when a file was deleted before it was read to its
	// end.
	lost func(name string)
	// broken counts lines that can't be read.
	broken int
}

// openReader starts a reader at place, or at the end of the files when
// place is nil: a new destination gets no history. It reports whether the
// place was found. When it wasn't, the files are read from their start by
// the rules of the way back.
func openReader(dir string, place *Place, recent []SentID, lost func(string)) (*reader, bool, error) {
	r := &reader{dir: dir, follow: record.NewFollower(dir), kinds: map[string]string{}, recent: map[string]SentID{}, lost: lost}
	for _, s := range recent {
		r.recent[s.ID] = s
	}
	if place != nil {
		r.lastTime = place.LastTime
	}
	// at is the file that holds the place: it is read from there, older
	// files are passed over, newer ones read whole.
	at := -1
	i := 0
	err := r.follow.Start(func(*record.FollowedFile) {}, func(name string, info os.FileInfo) (int64, error) {
		if place != nil && !place.Key.IsZero() && record.KeyOf(info) == place.Key && placeHolds(filepath.Join(dir, name), place) {
			at = i
		}
		i++
		return 0, nil
	})
	if err != nil {
		return nil, false, err
	}
	files := r.follow.Files()
	for i, ff := range files {
		path := filepath.Join(dir, ff.Name)
		switch {
		case place == nil || (at >= 0 && i < at):
			ff.Offset, err = record.EndOfLines(path)
		case i == at:
			ff.Offset = place.Offset
		default:
			ff.Offset = 0
		}
		if err != nil {
			return nil, false, err
		}
	}
	// The start records before the place tell the kind of the runs after
	// it. Each file starts with the start records of its runs, so only the
	// file read from its middle is scanned.
	scan := at
	if place == nil && len(files) > 0 {
		scan = len(files) - 1
	}
	if scan >= 0 && files[scan].Offset > 0 {
		if err := r.scanStarts(filepath.Join(dir, files[scan].Name), files[scan].Offset); err != nil {
			return nil, false, err
		}
	}
	found := place == nil || at >= 0
	r.recovering = !found
	return r, found, nil
}

// placeHolds checks that the line before the place is still the one it
// was: a file's identity can be reused by a new file.
func placeHolds(path string, p *Place) bool {
	if p.LastSum == "" {
		return p.Offset == 0
	}
	n := p.Offset - p.LastStart
	if n <= 0 || n > record.MaxLine {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, n)
	if _, err := f.ReadAt(b, p.LastStart); err != nil {
		return false
	}
	return lineSum(b) == p.LastSum
}

// oldestTime returns the time of the first request in the oldest file, to
// say from when records are still there.
func oldestTime(dir string, r *reader) time.Time {
	files := r.follow.Files()
	if len(files) == 0 {
		return time.Time{}
	}
	f, err := os.Open(filepath.Join(dir, files[0].Name))
	if err != nil {
		return time.Time{}
	}
	defer f.Close()
	var t time.Time
	scanLines(f, func(line []byte) bool {
		var h struct {
			Type string    `json:"type"`
			Time time.Time `json:"time"`
		}
		if json.Unmarshal(line, &h) == nil && h.Type == record.TypeRequest {
			t = h.Time
			return false
		}
		return true
	})
	return t
}

// scanLines calls line for each line of r until it returns false.
func scanLines(r io.Reader, line func([]byte) bool) {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		b, err := br.ReadBytes('\n')
		if len(b) > 0 && b[len(b)-1] == '\n' && len(b) <= record.MaxLine {
			if !line(b) {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// scanStarts reads the start records of a file before offset.
func (r *reader) scanStarts(path string, offset int64) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	scanLines(io.LimitReader(f, offset), func(line []byte) bool {
		if bytes.Contains(line, []byte(`"type":"start"`)) {
			r.start(line)
		}
		return true
	})
	return nil
}

// start notes a run's kind from its start record.
func (r *reader) start(line []byte) {
	var st struct {
		Run   string        `json:"run"`
		Input *record.Input `json:"input"`
	}
	if json.Unmarshal(line, &st) != nil || st.Run == "" {
		r.broken++
		return
	}
	kind := "files"
	if st.Input != nil {
		kind = st.Input.Kind
	}
	r.kinds[st.Run] = kind
}

// lineHead is what every line has.
type lineHead struct {
	Type  string `json:"type"`
	Run   string `json:"run"`
	Alert bool   `json:"alert"`
}

// next reads up to max alerts of live runs, passing over other lines. It
// returns them, and the last line read, so the place can move past the
// lines after the last alert too; its file is nil when no line was read.
func (r *reader) next(max int) ([]item, position, error) {
	var items []item
	var last position
	err := r.follow.PollUntil(func(ff *record.FollowedFile) {
		// A file forgotten: deleted, or written again under the same name
		// (W19), then read again from its start. Either way, recover.
		r.recovering = true
		if _, err := os.Stat(filepath.Join(r.dir, ff.Name)); err != nil && r.lost != nil && ff.Info != nil && ff.Offset < ff.Info.Size() {
			r.lost(ff.Name)
		}
	}, func(ff *record.FollowedFile, offset int64, line []byte) bool {
		if len(items) >= max {
			return false
		}
		if line == nil {
			// Longer than MaxLine: passed over; the place can't hold it.
			r.broken++
			return true
		}
		pos := position{file: ff, start: offset, end: offset + int64(len(line)), sum: lineSum(line)}
		last = pos
		var h lineHead
		if json.Unmarshal(line, &h) != nil {
			r.broken++
			return true
		}
		switch h.Type {
		case record.TypeStart:
			r.start(line)
		case record.TypeRequest:
			if !h.Alert || r.kinds[h.Run] != record.InputLive {
				return true
			}
			var rec record.Request
			if json.Unmarshal(line, &rec) != nil || rec.ID == "" {
				r.broken++
				return true
			}
			if _, done := r.recent[rec.ID]; done {
				return true
			}
			if r.recovering && !r.lastTime.IsZero() {
				if rec.Time.Before(r.lastTime.Add(-margin)) {
					return true
				}
				if rec.Time.After(r.lastTime.Add(margin)) {
					r.recovering = false
				}
			}
			items = append(items, item{rec: &rec, pos: pos})
		}
		return true
	})
	return items, last, err
}

// handled notes an alert handled, sent or not.
func (r *reader) handled(s SentID) {
	r.recent[s.ID] = s
	if s.Time.After(r.lastTime) {
		r.lastTime = s.Time
	}
	if len(r.recent) > maxRecent+maxRecent/4 {
		keep := pruneRecent(slices.Collect(mapValues(r.recent)), r.lastTime, s.At)
		clear(r.recent)
		for _, k := range keep {
			r.recent[k.ID] = k
		}
	}
}

func mapValues(m map[string]SentID) func(func(SentID) bool) {
	return func(yield func(SentID) bool) {
		for _, v := range m {
			if !yield(v) {
				return
			}
		}
	}
}

// pruneRecent keeps the alerts handled within a minute of lastTime and in
// the last ten minutes, at most maxRecent of the newest, oldest first.
func pruneRecent(list []SentID, lastTime, now time.Time) []SentID {
	list = slices.DeleteFunc(list, func(s SentID) bool {
		return s.Time.Before(lastTime.Add(-margin)) || now.Sub(s.At) > recentFor
	})
	slices.SortFunc(list, func(a, b SentID) int {
		if c := a.Time.Compare(b.Time); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	if n := len(list) - maxRecent; n > 0 {
		list = list[n:]
	}
	return list
}
