package alerts

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/EfeSipahi/ids-system/internal/record"
)

// StateFile is the name of the state file in the state folder: each
// destination's place in the record files and its state, and the open
// health problems. The dashboard reads it (AO10).
const StateFile = "state.json"

// State is the content of the state file.
type State struct {
	Schema int `json:"schema"`
	// Written is when the file was written; the dashboard tells from it
	// whether ids-alerts runs.
	Written time.Time `json:"written"`
	// Version is the program's version.
	Version      string                       `json:"version"`
	Open         []Problem                    `json:"open,omitempty"`
	Destinations map[string]*DestinationState `json:"destinations"`
	// Error is a problem of the whole program, such as settings that don't
	// load.
	Error string `json:"error,omitempty"`
}

// Place is where a destination is in the record files: after the line
// that starts at LastStart in the file Key, last seen under the name File,
// and ends at Offset. LastSum is that line's checksum: a file's identity
// can be reused by a new file, and the line tells (section 9 of the plan).
type Place struct {
	File      string         `json:"file"`
	Key       record.FileKey `json:"key"`
	Offset    int64          `json:"offset"`
	LastStart int64          `json:"last_start"`
	LastSum   string         `json:"last_sum,omitempty"`
	// LastID and LastTime are the id and the time of the last alert
	// handled; the time is for the way back after a rewrite.
	LastID   string    `json:"last_id,omitempty"`
	LastTime time.Time `json:"last_time,omitzero"`
}

// SentID is an alert handled recently, by its id and its record's time,
// for the way back after a rewrite. It is kept while the record's time is
// within a minute of the last one handled, and at most ten minutes.
type SentID struct {
	ID   string    `json:"id"`
	Time time.Time `json:"time"`
	At   time.Time `json:"at"`
}

// DestinationState is one destination's place and state.
type DestinationState struct {
	Place  *Place   `json:"place,omitempty"`
	Recent []SentID `json:"recent,omitempty"`
	// Sequence is the last syslog sequenceId used.
	Sequence int `json:"sequence,omitempty"`
	// Limit is the minute its limit is counting (AO8), written with the
	// place, so that a stop loses no alert past the limit and a start
	// doesn't give the minute its limit again.
	Limit *LimitState `json:"limit,omitempty"`

	// Shown is how the destination is shown, without secrets.
	Shown string `json:"shown"`
	// LastSent is when an event last reached it; LastError the last error,
	// without secrets, and ErrorSince when the errors began.
	LastSent   time.Time `json:"last_sent,omitzero"`
	LastError  string    `json:"last_error,omitempty"`
	ErrorSince time.Time `json:"error_since,omitzero"`
	// Sent and NotSent count events since the state file was made.
	Sent    int `json:"sent"`
	NotSent int `json:"not_sent"`
	// Waiting is how many alerts of the records it hasn't handled yet.
	Waiting int `json:"waiting"`
	// Queue holds the health events not sent yet, oldest first; at most
	// maxQueue.
	Queue []Event `json:"queue,omitempty"`
}

// maxQueue bounds a destination's health events waiting; the oldest go
// first when it is full.
const maxQueue = 200

// ReadState reads the state file of dir; a missing one is empty.
func ReadState(dir string) (*State, error) {
	raw, err := os.ReadFile(filepath.Join(dir, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return &State{Schema: 1, Destinations: map[string]*DestinationState{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	if s.Destinations == nil {
		s.Destinations = map[string]*DestinationState{}
	}
	return &s, nil
}

// WriteState writes the state file: a new file renamed over the old one,
// so a reader never sees half of it. It can be read by the group, for the
// dashboard.
func WriteState(dir string, s *State) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+StateFile+".new-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(append(data, '\n'))
	if err == nil {
		err = tmp.Chmod(0o640)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, filepath.Join(dir, StateFile))
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}
