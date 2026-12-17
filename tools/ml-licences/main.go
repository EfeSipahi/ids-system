// Command ml-licences writes the note that a release ships in licenses/
// for the ML models of share/models: each model, where it comes from, and
// the sources of its training data with their licences, as each package's
// model.json lists them (ML10 of docs/ml/development-plan-ml-layer.md).
//
//	go run ./tools/ml-licences MODELS-FOLDER > licenses/ML-models.txt
//
// It opens each package as the IDS does first, checking every file
// against its SHA-256 and the package's vectors, and fails when one does
// not open, when the folder has no package, or when a package's
// model.json lists no licences.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/EfeSipahi/ids-system/internal/ml"
	_ "github.com/EfeSipahi/ids-system/internal/ml/ngramlr"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: ml-licences MODELS-FOLDER")
		os.Exit(2)
	}
	text, err := note(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "ml-licences:", err)
		os.Exit(1)
	}
	fmt.Print(text)
}

// note returns the text for the packages of a models folder.
func note(folder string) (string, error) {
	list := ml.List(folder)
	if len(list) == 0 {
		return "", fmt.Errorf("%s has no model package", folder)
	}
	var b strings.Builder
	b.WriteString("The ML models in share/models, and the data each was trained on.\n")
	b.WriteString("A licence of \"none\" means its source was published without a licence.\n")
	for _, l := range list {
		if l.Error != "" {
			return "", fmt.Errorf("%s: %s", l.Ref, l.Error)
		}
		if _, err := ml.OpenRef(folder, l.Ref.Name, l.Ref.Version); err != nil {
			return "", err
		}
		m := l.Manifest
		var licences [][2]string
		if len(m.Licences) == 0 || json.Unmarshal(m.Licences, &licences) != nil || len(licences) == 0 {
			return "", fmt.Errorf("%s: its model.json lists no licences", l.Ref)
		}
		fmt.Fprintf(&b, "\n%s %s (engine %s)\n", m.Name, m.Version, m.Engine)
		if src := source(m.Source); src != "" {
			fmt.Fprintf(&b, "  From: %s\n", src)
		}
		if m.Data != "" {
			fmt.Fprintf(&b, "  Trained on: %s\n", m.Data)
		}
		b.WriteString("  Its data's sources and their licences:\n")
		for _, p := range licences {
			fmt.Fprintf(&b, "    %s: %s\n", p[0], p[1])
		}
	}
	return b.String(), nil
}

// source names where a model comes from: its project, model and commit.
func source(raw json.RawMessage) string {
	var src map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &src) != nil {
		return ""
	}
	var parts []string
	for _, k := range []string{"project", "model"} {
		if v, ok := src[k].(string); ok && v != "" {
			parts = append(parts, v)
		}
	}
	if v, ok := src["lorica_commit"].(string); ok && v != "" {
		parts = append(parts, "commit "+v)
	}
	return strings.Join(parts, ", ")
}
