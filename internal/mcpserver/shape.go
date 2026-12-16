package mcpserver

// The shared reshaper of part 2 (docs/mcp/development-plan-mcp-2.md,
// section 4): a tool of part 2 gives the dashboard's answer itself, made
// safe and small in the same ways part 1's typed results are. Each tool
// names where its answer holds text that whoever sent a request chose;
// that text moves into a field named from_request beside it, cut to its
// limit. The page-only parts are dropped, one list is paged 50 rows at a
// time, any other list is cut to 50 rows, and the result stays under
// 64 KB. TestFromRequestEverywhere checks that no request text is left
// outside from_request.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// shape says how one tool's answer becomes its result.
type shape struct {
	// fromRequest are the places of request text: keys from the top,
	// "*" for every item of a list, ending in the key that moves.
	fromRequest []place
	// drop are the places dropped: parts that only the page uses.
	drop []string
	// long are places of long texts that are not a request's, such as a
	// profile's text: cut where they are.
	long []place
	// rows is the top-level list given 50 rows a page, if any.
	rows string
}

// place is where request text is, and the cut of its strings.
type place struct {
	path string
	cut  int
}

// Result is a part 2 tool's result: the dashboard's answer, reshaped.
type Result = map[string]any

// jsonNumber is a number of a dashboard's answer, as reshape keeps it.
type jsonNumber = json.Number

// shaped calls the dashboard and reshapes its answer.
func (s *Server) shaped(ctx context.Context, method, path string, q url.Values, body any, sh shape, page int) (Result, error) {
	var raw json.RawMessage
	if err := s.d.call(ctx, method, path, q, body, &raw); err != nil {
		return nil, err
	}
	return reshape(raw, sh, page)
}

// reshape makes a dashboard answer a tool's result (see shape).
func reshape(raw []byte, sh shape, page int) (Result, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("the dashboard's answer is not what ids-mcp expects: %v", err)
	}
	res, ok := v.(map[string]any)
	if !ok {
		res = Result{"items": v}
	}
	c := &cuts{}
	for _, d := range sh.drop {
		parts := strings.Split(d, ".")
		eachParent(res, parts[:len(parts)-1], func(m map[string]any) { delete(m, parts[len(parts)-1]) })
	}
	for _, p := range sh.long {
		parts := strings.Split(p.path, ".")
		key := parts[len(parts)-1]
		eachParent(res, parts[:len(parts)-1], func(m map[string]any) {
			if x, ok := m[key]; ok {
				m[key] = cutAll(c, x, p.cut)
			}
		})
	}
	for _, p := range sh.fromRequest {
		parts := strings.Split(p.path, ".")
		key := parts[len(parts)-1]
		eachParent(res, parts[:len(parts)-1], func(m map[string]any) {
			x, ok := m[key]
			if !ok || x == nil {
				return
			}
			delete(m, key)
			fr, _ := m["from_request"].(map[string]any)
			if fr == nil {
				fr = map[string]any{}
				m["from_request"] = fr
			}
			fr[key] = cutAll(c, x, p.cut)
		})
	}
	var paged []any
	if sh.rows != "" {
		list, _ := res[sh.rows].([]any)
		total := len(list)
		if page < 1 {
			page = 1
		}
		pages := (total + maxRows - 1) / maxRows
		from := min((page-1)*maxRows, total)
		paged = list[from:min(from+maxRows, total)]
		res[sh.rows] = paged
		res["page"], res["pages"], res["rows_in_all"] = page, max(pages, 1), total
	}
	cutLists(c, res, sh.rows, "")
	if sh.rows != "" {
		fit(c, func() int { return jsonSize(res) }, func() bool {
			if len(paged) == 0 {
				return false
			}
			paged = paged[:len(paged)-1]
			res[sh.rows] = paged
			return true
		})
	}
	if l := c.list(); len(l) > 0 {
		res["cut"] = l
	}
	if jsonSize(res) > maxResult {
		return nil, fmt.Errorf("the answer is larger than 64 KB; ask for a narrower one")
	}
	return res, nil
}

// eachParent calls f with every object that the keys lead to; "*" goes
// into every item of a list, or every value of an object.
func eachParent(v any, keys []string, f func(map[string]any)) {
	if len(keys) == 0 {
		if m, ok := v.(map[string]any); ok {
			f(m)
		}
		return
	}
	switch x := v.(type) {
	case map[string]any:
		if keys[0] == "*" {
			for _, item := range x {
				eachParent(item, keys[1:], f)
			}
			return
		}
		eachParent(x[keys[0]], keys[1:], f)
	case []any:
		if keys[0] != "*" {
			return
		}
		for _, item := range x {
			eachParent(item, keys[1:], f)
		}
	}
}

// cutAll cuts every string inside v, keys of objects included.
func cutAll(c *cuts, v any, max int) any {
	switch x := v.(type) {
	case string:
		return c.text(x, max)
	case []any:
		for i := range x {
			x[i] = cutAll(c, x[i], max)
		}
		return x
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[c.text(k, max)] = cutAll(c, item, max)
		}
		return out
	}
	return v
}

// cutLists cuts every list but the paged one to maxRows, with a note.
func cutLists(c *cuts, v any, paged, at string) {
	switch x := v.(type) {
	case map[string]any:
		for k, item := range x {
			where := strings.TrimPrefix(at+"."+k, ".")
			if l, ok := item.([]any); ok && where != paged && len(l) > maxRows {
				c.notes = append(c.notes, fmt.Sprintf("%s: the first %d of %d", where, maxRows, len(l)))
				x[k] = l[:maxRows]
			}
			cutLists(c, x[k], paged, where)
		}
	case []any:
		for _, item := range x {
			cutLists(c, item, paged, at)
		}
	}
}
