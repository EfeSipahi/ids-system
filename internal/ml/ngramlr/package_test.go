package ngramlr

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/ml"
)

// TestV6Package opens the repository's v6 package: every file against its
// SHA-256, every field, rule and request vector against Lorica's answer.
func TestV6Package(t *testing.T) {
	p, err := ml.Open("../../../models/lorica-6")
	if err != nil {
		t.Fatal(err)
	}
	if p.ID() != "lorica 6" {
		t.Fatalf("ID %q", p.ID())
	}
}

// TestTamperedWeightsRefused changes one weight that a common n-gram uses,
// with model.json's SHA-256 updated to match: the vectors must catch it.
func TestTamperedWeightsRefused(t *testing.T) {
	dir := copyPackage(t, "../../../models/lorica-6")
	w, err := os.ReadFile(filepath.Join(dir, "weights.f32"))
	if err != nil {
		t.Fatal(err)
	}
	col := column("e", 1<<20)
	binary.LittleEndian.PutUint32(w[4*col:], math.Float32bits(math.Float32frombits(binary.LittleEndian.Uint32(w[4*col:]))+0.5))
	writeAndRehash(t, dir, "weights.f32", w)
	_, err = ml.Open(dir)
	if err == nil || !strings.Contains(err.Error(), "does not give Lorica's answers") {
		t.Fatalf("a changed weight was not caught: %v", err)
	}
	t.Log(err)
}

func copyPackage(t *testing.T, src string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "lorica-6")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writeAndRehash(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
	mj, err := os.ReadFile(filepath.Join(dir, "model.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(mj, &m); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	m["files"].(map[string]any)[name] = "sha256:" + hex.EncodeToString(sum[:])
	out, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "model.json"), out, 0o644); err != nil {
		t.Fatal(err)
	}
}
