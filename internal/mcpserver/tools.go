package mcpserver

// What every tool shares (choices 18 to 21 of
// docs/mcp/development-plan-mcp.md): adding a tool, the cuts of long
// texts and long results, and the dashboard's errors as tool errors.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The cuts (choice 18): what a text of a request may be at most, in bytes,
// and how many rows and bytes one result may have.
const (
	cutPath    = 300 // a path, a query, a Referer
	cutAgent   = 200 // a User-Agent
	cutText    = 256 // body_reason, an issue, a finding's matched value and data
	cutRule    = 4000
	cutProfile = 8000
	maxRows    = 50
	maxResult  = 64 << 10
)

// cuts notes what a result left out, for its "cut" field.
type cuts struct {
	texts bool
	notes []string
}

// text returns s, cut to max bytes without splitting a character, with
// "…" when it was cut.
func (c *cuts) text(s string, max int) string {
	if len(s) <= max {
		return s
	}
	c.texts = true
	end := max
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "…"
}

func (c *cuts) list() []string {
	out := slices.Clone(c.notes)
	if c.texts {
		out = append(out, "texts longer than their limit end in …: paths and queries at 300 bytes, User-Agents at 200, other request texts at 256")
	}
	return out
}

// fit drops rows from the end of a result until its JSON is at most
// maxResult bytes. size gives the JSON's size and drop takes one row away,
// returning false when there is none left to drop.
func fit(c *cuts, size func() int, drop func() bool) {
	dropped := 0
	for size() > maxResult && drop() {
		dropped++
	}
	if dropped > 0 {
		c.notes = append(c.notes, fmt.Sprintf("%d rows left out to keep the result under 64 KB; ask for a narrower list", dropped))
	}
}

func jsonSize(v any) int {
	b, _ := json.Marshal(v)
	return len(b)
}

// addTool adds a tool whose handler takes In and gives Out; an error
// becomes a tool error with what to do (choice 21).
func addTool[In, Out any](s *Server, t *mcp.Tool, h func(context.Context, In) (Out, error)) {
	s.names = append(s.names, t.Name)
	mcp.AddTool(s.mcp, t, func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		out, err := h(ctx, in)
		if err != nil {
			var zero Out
			return nil, zero, toolError(err)
		}
		return nil, out, nil
	})
}

// readOnly are the annotations of a tool that changes nothing.
func readOnly(title string) *mcp.ToolAnnotations {
	closed := false
	return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &closed}
}

// toolError says what went wrong and what to do (choice 21). The
// dashboard's own message comes first: it says what it refused and why.
func toolError(err error) error {
	var e *Error
	if !errors.As(err, &e) {
		return err
	}
	var do string
	switch e.Status {
	case http.StatusUnauthorized:
		do = "The access token no longer works. Its owner makes a new one on the dashboard's Account page, and ids-mcp is started again with it."
	case http.StatusForbidden:
		do = "The token's role doesn't allow this. Tell the person; don't try another way around it."
	case http.StatusNotFound:
		do = "Check the name or id; the list tools give them."
	case http.StatusConflict:
		do = "The IDS's configuration is in use or not set; try again in a minute, or tell the person."
	case http.StatusUnprocessableEntity:
		do = "Correct the change as the message says and try again."
	case http.StatusTooManyRequests:
		do = "A limit of the token is reached; wait as the message says."
	case http.StatusBadRequest:
		do = "Correct the arguments as the message says."
	}
	msg := e.Error()
	if do != "" {
		msg += ". " + do
	}
	return errors.New(msg)
}

// ---- Arguments ----

var (
	validID   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	validName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

var ranges = []string{"1h", "24h", "7d", "all"}

func checkRange(r string) error {
	if r != "" && !slices.Contains(ranges, r) {
		return fmt.Errorf("range %q: give 1h, 24h, 7d or all", r)
	}
	return nil
}

func checkApp(name string) error {
	if name != "" && !validName.MatchString(name) {
		return fmt.Errorf("application %q: give a name as list_applications gives it", name)
	}
	return nil
}

// query builds a query from pairs, leaving out empty values and zeros.
func query(pairs ...any) url.Values {
	q := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		k := pairs[i].(string)
		switch v := pairs[i+1].(type) {
		case string:
			if v != "" {
				q.Set(k, v)
			}
		case int:
			if v != 0 {
				q.Set(k, fmt.Sprint(v))
			}
		}
	}
	return q
}

// when writes a time for a result, or "" for none.
func when(t time.Time) string {
	if t.IsZero() || t.Year() < 2 {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *Server) get(ctx context.Context, path string, q url.Values, out any) error {
	return s.d.call(ctx, http.MethodGet, path, q, nil, out)
}

func (s *Server) post(ctx context.Context, path string, body, out any) error {
	return s.d.call(ctx, http.MethodPost, path, nil, body, out)
}

// pathOf escapes one part of a path.
func pathOf(parts ...string) string {
	for i, p := range parts {
		if i > 0 {
			parts[i] = url.PathEscape(p)
		}
	}
	return strings.Join(parts, "/")
}
