package main

import (
	"strings"
	"testing"
)

// The note of the repository's models names lorica 6 and each source of
// its data with its licence; an empty folder is refused.
func TestNote(t *testing.T) {
	text, err := note("../../models")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"lorica 6 (engine ngram-logreg)", "commit 01113ca7f92a", "modsec-learn: none", "open-appsec: Apache-2.0", "ModSec-WP, Zenodo 21872151 (request vectors only): CC-BY-4.0"} {
		if !strings.Contains(text, want) {
			t.Errorf("the note has no %q:\n%s", want, text)
		}
	}
	if _, err := note(t.TempDir()); err == nil || !strings.Contains(err.Error(), "no model package") {
		t.Errorf("an empty folder: %v", err)
	}
}
