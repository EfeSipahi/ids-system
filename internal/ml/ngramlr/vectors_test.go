package ngramlr

import (
	"encoding/json"
	"testing"

	"github.com/EfeSipahi/ids-system/internal/ml"
)

// TestVectorsCounted makes sure that the package's vectors are all read
// and of the kinds the checks look for.
func TestVectorsCounted(t *testing.T) {
	vs, err := ml.ReadVectors("../../../models/lorica-6")
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, k := range []string{"about", "field", "request", "rule"} {
		n[k] = len(ml.OfKind(vs, k))
	}
	if n["field"] < 3000 || n["request"] < 1000 || n["rule"] < 1000 {
		t.Fatalf("vectors: %v", n)
	}
	var path, deser int
	for _, v := range ml.OfKind(vs, "rule") {
		var r RuleVector
		if err := json.Unmarshal(v.Raw, &r); err != nil {
			t.Fatal(err)
		}
		switch r.Rule {
		case ml.RulePath:
			path++
		case ml.RuleDeser:
			deser++
		}
	}
	if path == 0 || deser == 0 {
		t.Fatalf("rule vectors: %d path, %d deser", path, deser)
	}
}
