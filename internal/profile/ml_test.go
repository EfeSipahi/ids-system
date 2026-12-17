package profile

import (
	"strings"
	"testing"
)

func TestMLSectionRefused(t *testing.T) {
	for _, tc := range []struct {
		name, text, want string
	}{
		{"mode", `{"ml": {"mode": "block"}}`, `ml: mode "block" is not one of off, monitor, alert`},
		{"unknown field", `{"ml": {"treshold": 1.5}}`, `unknown field "treshold"`},
		{"no reason", `{"ml": {"exceptions": [{"location": "cookie", "name": "mq"}]}}`, "ml: exceptions[0]: reason is missing"},
		{"location", `{"ml": {"exceptions": [{"location": "cookies", "name": "mq", "reason": "r"}]}}`, `location "cookies" is not one of`},
		{"name missing", `{"ml": {"exceptions": [{"location": "header", "reason": "r"}]}}`, "name is missing; name the header field"},
		{"name on path", `{"ml": {"exceptions": [{"location": "path", "name": "x", "reason": "r"}]}}`, "a field of path has no name"},
		{"name on body-raw", `{"ml": {"exceptions": [{"location": "body-raw", "name": "x", "reason": "r"}]}}`, "a field of body-raw has no name"},
		{"relative path", `{"ml": {"exceptions": [{"location": "cookie", "name": "mq", "paths": ["shop"], "reason": "r"}]}}`, `paths[0] "shop"`},
		{"endpoint path", `{"ml": {"exceptions": [{"location": "cookie", "name": "mq", "paths": ["/item/{id}"], "reason": "r"}]}}`, "{name} is for endpoints"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeProfile(t, tc.text))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestMLSkip(t *testing.T) {
	p, err := Parse("p.json", []byte(`{"ml": {"mode": "alert", "threshold": 1.5, "exceptions": [
		{"location": "cookie", "name": "mq", "paths": ["/shop/*"], "reason": "a tracking cookie"},
		{"location": "header", "name": "X-Token", "reason": "a signed token"},
		{"location": "path", "paths": ["/files/*"], "reason": "file names"},
		{"location": "body-json", "name": "doc.html", "reason": "an editor"}
	]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.ML.Mode != MLAlert || *p.ML.Threshold != 1.5 {
		t.Fatalf("ml %+v", p.ML)
	}
	for _, tc := range []struct {
		path, location, name string
		skipped              bool
	}{
		{"/shop/cart", "cookie", "mq", true},
		{"/shop", "cookie", "mq", false},
		{"/other", "cookie", "mq", false},
		{"/shop/cart", "cookie", "MQ", false},
		{"/shop/cart", "query", "mq", false},
		{"/anywhere", "header", "x-token", true},
		{"/anywhere", "header", "X-TOKEN", true},
		{"/anywhere", "header", "X-Tokens", false},
		{"/files/a.txt", "path", "", true},
		{"/other", "path", "", false},
		{"/x", "body-json", "doc.html", true},
		{"/x", "body-json", "doc", false},
	} {
		skip := p.MLSkip(tc.path)
		got := skip != nil && skip(tc.location, tc.name)
		if got != tc.skipped {
			t.Errorf("%s %s %q: skipped %v, want %v", tc.path, tc.location, tc.name, got, tc.skipped)
		}
	}
	none, err := Parse("p.json", []byte(`{"ml": {"mode": "monitor"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if none.MLSkip("/") != nil {
		t.Error("a profile without ML exceptions skips something")
	}
	var nilProfile *Profile
	if nilProfile.MLSkip("/") != nil {
		t.Error("a nil profile skips something")
	}
}

func TestCheckMLException(t *testing.T) {
	if err := CheckMLException(MLException{Location: "referer", Reason: "r"}); err != nil {
		t.Errorf("referer: %v", err)
	}
	if err := CheckMLException(MLException{Location: "query", Name: "q", Paths: []string{"/a", "/b/*"}, Reason: "r"}); err != nil {
		t.Errorf("query: %v", err)
	}
	if err := CheckMLException(MLException{Location: "query", Name: "q", Reason: " "}); err == nil {
		t.Error("a blank reason was taken")
	}
}
