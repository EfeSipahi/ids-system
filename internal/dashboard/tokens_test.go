package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EfeSipahi/ids-system/internal/profile"
)

// bearerDo sends a request with an access token, and a session cookie when
// given.
func (d *testDashboard) bearerDo(method, target, token string, body any, session *http.Cookie) *httptest.ResponseRecorder {
	var r *http.Request
	if body != nil {
		data, _ := json.Marshal(body)
		r = httptest.NewRequest(method, "https://127.0.0.1"+target, strings.NewReader(string(data)))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, "https://127.0.0.1"+target, nil)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if session != nil {
		r.AddCookie(session)
	}
	w := httptest.NewRecorder()
	d.h.ServeHTTP(w, r)
	return w
}

// nowClock sets the dashboard's clock to the real time: a user is added
// at the real time, and a token made before its owner never works.
func (d *testDashboard) nowClock() {
	d.clock.set(time.Now().UTC().Add(time.Second))
}

// token makes a token directly in the store.
func (d *testDashboard) token(t *testing.T, owner, name, role string) (string, storedToken) {
	t.Helper()
	secret, st, err := d.srv.tokens.make(owner, d.srv.auth.users.role(owner), name, role, 30, false)
	if err != nil {
		t.Fatal(err)
	}
	return secret, st
}

var tokenForm = regexp.MustCompile(`^ids_[A-Z2-7]{26}$`)

// TestTokenStore (MC10, choices 1 and 2): what a token may be, the file,
// the owner's tokens, revoking, and ended tokens.
func TestTokenStore(t *testing.T) {
	dir := t.TempDir()
	c := newClock()
	tk, err := openTokens(dir, c.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, ownerRole, role string
		days                  int
		want                  string
	}{
		{"", RoleAdmin, RoleViewer, 30, "name"},
		{"a b", RoleAdmin, RoleViewer, 30, "name"},
		{strings.Repeat("a", 41), RoleAdmin, RoleViewer, 30, "name"},
		{"x", RoleAdmin, RoleAdmin, 90, "an admin's token lasts 7 or 30 days"},
		{"x", RoleAnalyst, RoleAdmin, 30, "above yours"},
		{"x", RoleAdmin, "root", 30, "a viewer, an analyst or an admin"},
		{"x", RoleViewer, RoleAnalyst, 30, "above yours"},
		{"x", RoleAdmin, RoleViewer, 10, "7, 30 or 90"},
		{"x", RoleAdmin, RoleViewer, 0, "7, 30 or 90"},
	} {
		if _, _, err := tk.make("ana", tc.ownerRole, tc.name, tc.role, tc.days, false); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("make %q %s by %s for %d days: %v", tc.name, tc.role, tc.ownerRole, tc.days, err)
		}
	}
	secret, st, err := tk.make("ana", RoleAnalyst, "claude", RoleAnalyst, 30, true)
	if err != nil {
		t.Fatal(err)
	}
	if !tokenForm.MatchString(secret) {
		t.Errorf("token %q", secret)
	}
	if !st.Expires.Equal(t0.Add(30*24*time.Hour)) || !st.Addresses || st.Owner != "ana" || st.Role != RoleAnalyst {
		t.Errorf("stored: %+v", st)
	}
	// The file holds the hash, never the token, and only its owner reads it.
	path := filepath.Join(dir, TokensFile)
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), secret) || strings.Contains(string(data), secret[4:]) || !strings.Contains(string(data), tokenHash(secret)) {
		t.Errorf("file:\n%s", data)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode().Perm())
	}
	if got, ok := tk.find(secret); !ok || got.ID != st.ID {
		t.Errorf("find: %v %+v", ok, got)
	}
	if _, ok := tk.find(secret + "A"); ok {
		t.Error("a wrong token was found")
	}
	if _, _, err := tk.make("ana", RoleAnalyst, "claude", RoleViewer, 7, false); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("same name twice: %v", err)
	}
	// Another program's reader sees the token.
	other, _ := openTokens(dir, c.now)
	if _, ok := other.find(secret); !ok {
		t.Error("a second reader does not see the token")
	}

	// At most 20 a user.
	for i := range maxTokensPerUser - 1 {
		if _, _, err := tk.make("ana", RoleAnalyst, fmt.Sprint("t", i), RoleViewer, 7, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := tk.make("ana", RoleAnalyst, "one-more", RoleViewer, 7, false); err == nil || !strings.Contains(err.Error(), "20 tokens") {
		t.Errorf("21st token: %v", err)
	}
	if _, _, err := tk.make("bo", RoleViewer, "bo1", RoleViewer, 90, false); err != nil {
		t.Errorf("another user's token: %v", err)
	}

	// Revoking: one's own, never another's unless admin.
	if _, err := tk.revoke(st.ID, "bo", false); err != errNoToken {
		t.Errorf("bo revokes ana's: %v", err)
	}
	if _, err := tk.revoke(st.ID, "ana", false); err != nil {
		t.Errorf("ana revokes hers: %v", err)
	}
	if _, ok := tk.find(secret); ok {
		t.Error("a revoked token is found")
	}
	if _, err := tk.revoke(st.ID, "ana", false); err != errNoToken {
		t.Errorf("revoked twice: %v", err)
	}
	all := tk.all()
	if len(all) != 20 || slices.ContainsFunc(all, func(ti tokenInfo) bool { return ti.ID == st.ID }) {
		t.Errorf("%d tokens listed", len(all))
	}

	// An ended token is listed as ended for 30 days, then left out.
	c.advance(8 * 24 * time.Hour)
	ended := 0
	for _, ti := range tk.all() {
		if ti.Ended {
			ended++
		}
	}
	if ended != 19 {
		t.Errorf("%d ended after 8 days, want the 19 of 7 days", ended)
	}
	c.advance(30 * 24 * time.Hour)
	if _, _, err := tk.make("bo", RoleViewer, "bo2", RoleViewer, 7, false); err != nil {
		t.Fatal(err)
	}
	if n := len(tk.all()); n != 2 {
		t.Errorf("%d tokens after the ended ones went, want bo's 2", n)
	}

	// The owner's tokens go with the owner.
	if n, err := tk.removeOwner("bo"); n != 2 || err != nil {
		t.Errorf("removeOwner: %d %v", n, err)
	}
	if n := len(tk.all()); n != 0 {
		t.Errorf("%d tokens left", n)
	}
}

// TestRateBucket (choice 9): a burst, then the rate.
func TestRateBucket(t *testing.T) {
	var b rateBucket
	now := t0
	for i := range 20 {
		if w := b.take(now, 20, 2); w != 0 {
			t.Fatalf("use %d waits %v", i+1, w)
		}
	}
	if w := b.take(now, 20, 2); w != 500*time.Millisecond {
		t.Errorf("21st use waits %v", w)
	}
	now = now.Add(time.Second)
	for i := range 2 {
		if w := b.take(now, 20, 2); w != 0 {
			t.Errorf("after a second, use %d waits %v", i+1, w)
		}
	}
	if w := b.take(now, 20, 2); w == 0 {
		t.Error("a third use after a second does not wait")
	}
}

// TestTokenAPI (MC10): making, listing and revoking tokens on the Account
// and Users pages.
func TestTokenAPI(t *testing.T) {
	d := newDashboard(t, "")
	d.nowClock()
	admin := d.login(t, "admin", d.password)
	passwords := map[string]string{}
	sessions := map[string]*http.Cookie{}
	for _, name := range []string{"vi", "ana"} {
		role := RoleViewer
		if name == "ana" {
			role = RoleAnalyst
		}
		p, err := AddUser(d.cfg.StateDir, name, role)
		if err != nil {
			t.Fatal(err)
		}
		passwords[name], sessions[name] = p, d.login(t, name, p)
	}
	mk := func(user, name, role string, days int) *httptest.ResponseRecorder {
		return d.postJSON("/api/tokens", tokenRequest{Action: "make", Name: name, Role: role, Days: days, Password: passwords[user]}, sessions[user])
	}
	if w := mk("vi", "x", RoleAnalyst, 30); w.Code != 400 || !strings.Contains(w.Body.String(), "above yours") {
		t.Errorf("viewer makes an analyst token: %d %s", w.Code, w.Body)
	}
	if w := d.postJSON("/api/tokens", tokenRequest{Action: "make", Name: "x", Role: RoleViewer, Days: 30, Password: "wrong"}, sessions["ana"]); w.Code != http.StatusForbidden {
		t.Errorf("wrong password: %d %s", w.Code, w.Body)
	}
	if w := mk("ana", "x", RoleAdmin, 30); w.Code != 400 {
		t.Errorf("admin token: %d %s", w.Code, w.Body)
	}
	w := mk("ana", "claude", RoleAnalyst, 30)
	var made struct {
		Token string    `json:"token"`
		Info  tokenInfo `json:"info"`
	}
	decode(t, w, &made)
	if w.Code != 200 || !tokenForm.MatchString(made.Token) || made.Info.Role != RoleAnalyst || made.Info.Owner != "ana" {
		t.Fatalf("make: %d %s", w.Code, w.Body)
	}
	if w := mk("vi", "watch", RoleViewer, 7); w.Code != 200 {
		t.Fatalf("viewer's token: %d %s", w.Code, w.Body)
	}

	// The lists never hold the token or its hash; an admin sees all.
	var list struct {
		Tokens []tokenInfo `json:"tokens"`
		All    []tokenInfo `json:"all"`
		Roles  []string    `json:"roles"`
		Days   []int       `json:"days"`
	}
	w = d.do("GET", "/api/tokens", nil, sessions["ana"])
	decode(t, w, &list)
	if len(list.Tokens) != 1 || list.All != nil || !slices.Equal(list.Roles, []string{RoleViewer, RoleAnalyst}) || !slices.Equal(list.Days, tokenDays) {
		t.Errorf("ana's list: %s", w.Body)
	}
	if strings.Contains(w.Body.String(), made.Token[4:]) || strings.Contains(w.Body.String(), tokenHash(made.Token)) || strings.Contains(w.Body.String(), "sha256") {
		t.Errorf("the list shows the token: %s", w.Body)
	}
	list.All = nil
	decode(t, d.do("GET", "/api/tokens", nil, sessions["vi"]), &list)
	if !slices.Equal(list.Roles, []string{RoleViewer}) {
		t.Errorf("a viewer may give %v", list.Roles)
	}
	decode(t, d.do("GET", "/api/tokens", nil, admin), &list)
	if len(list.Tokens) != 0 || len(list.All) != 2 {
		t.Errorf("admin's list: %+v", list)
	}

	// Revoking: not another's, unless an admin.
	if w := d.postJSON("/api/tokens", tokenRequest{Action: "revoke", ID: made.Info.ID}, sessions["vi"]); w.Code != http.StatusNotFound {
		t.Errorf("vi revokes ana's: %d", w.Code)
	}
	if w := d.postJSON("/api/tokens", tokenRequest{Action: "revoke", ID: made.Info.ID}, admin); w.Code != 200 {
		t.Errorf("admin revokes ana's: %d %s", w.Code, w.Body)
	}
	if w := d.bearerDo("GET", "/api/token", made.Token, nil, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("a revoked token: %d", w.Code)
	}
	if w := d.postJSON("/api/tokens", tokenRequest{Action: "lend"}, admin); w.Code != 400 {
		t.Errorf("unknown action: %d", w.Code)
	}

	// The change log has who made and revoked what.
	var got []string
	for _, c := range changes(t, d.cfg.StateDir) {
		got = append(got, c.User+" "+c.Action+" "+c.Target+" "+c.Role)
	}
	if want := "ana token_created ana analyst,vi token_created vi viewer,admin token_revoked ana analyst"; strings.Join(got, ",") != want {
		t.Errorf("change log: %s", strings.Join(got, ","))
	}
	// A token can't make tokens.
	_, other := d.token(t, "ana", "other", RoleViewer)
	secret, _ := d.token(t, "ana", "maker", RoleAnalyst)
	if w := d.bearerDo("POST", "/api/tokens", secret, tokenRequest{Action: "revoke", ID: other.ID}, nil); w.Code != http.StatusForbidden {
		t.Errorf("a token revokes a token: %d %s", w.Code, w.Body)
	}
}

// TestTokenBearer (choices 4, 6, 7, 8): who a token is, a token alone
// judges a request, the role as the owner's changes, ended and refused
// tokens, and the limit of wrong tokens from one address.
func TestTokenBearer(t *testing.T) {
	dir := t.TempDir()
	sampleRecords(t, dir)
	d := newDashboard(t, dir)
	d.nowClock()
	admin := d.login(t, "admin", d.password)
	if _, err := AddUser(d.cfg.StateDir, "ana", RoleAnalyst); err != nil {
		t.Fatal(err)
	}
	analyst, ast := d.token(t, "ana", "claude", RoleAnalyst)
	viewer, _ := d.token(t, "ana", "reader", RoleViewer)

	var who map[string]any
	w := d.bearerDo("GET", "/api/token", analyst, nil, nil)
	decode(t, w, &who)
	if w.Code != 200 || who["name"] != "claude" || who["owner"] != "ana" || who["role"] != RoleAnalyst || who["version"] == "" || who["id"] == "" || who["addresses"] != false {
		t.Errorf("who: %d %s", w.Code, w.Body)
	}
	if w := d.do("GET", "/api/token", nil, admin); w.Code != 400 {
		t.Errorf("/api/token with a login: %d", w.Code)
	}
	if w := d.bearerDo("GET", "/api/overview", viewer, nil, nil); w.Code != 200 {
		t.Errorf("overview: %d %s", w.Code, w.Body)
	}
	// The token alone judges the request: not the admin's cookie with it.
	if w := d.bearerDo("GET", "/api/dashboard-settings", analyst, nil, admin); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "access token can't use this") {
		t.Errorf("token and an admin's cookie: %d %s", w.Code, w.Body)
	}
	if w := d.bearerDo("GET", "/api/overview", "ids_WRONGWRONGWRONGWRONGWRONG", nil, admin); w.Code != http.StatusUnauthorized {
		t.Errorf("a wrong token and an admin's cookie: %d", w.Code)
	}
	if w := d.bearerDo("GET", "/", analyst, nil, admin); w.Code != http.StatusForbidden {
		t.Errorf("a page with a token: %d", w.Code)
	}
	for _, h := range [][]string{{"Basic YWRtaW46eA=="}, {"Bearer"}, {"Bearer " + analyst, "Bearer " + analyst}, {"Token " + analyst}} {
		r := httptest.NewRequest("GET", "https://127.0.0.1/api/overview", nil)
		for _, v := range h {
			r.Header.Add("Authorization", v)
		}
		r.AddCookie(admin)
		w := httptest.NewRecorder()
		d.h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("Authorization %q: %d", h, w.Code)
		}
	}
	if w := d.bearerDo("POST", "/api/test", viewer, nil, nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "it needs analyst") {
		t.Errorf("viewer token tests: %d %s", w.Code, w.Body)
	}

	// The owner's role caps the token's.
	if err := d.srv.auth.users.setRole("ana", RoleViewer); err != nil {
		t.Fatal(err)
	}
	w = d.bearerDo("GET", "/api/token", analyst, nil, nil)
	decode(t, w, &who)
	if who["role"] != RoleViewer {
		t.Errorf("the role after the owner's went down: %s", w.Body)
	}
	if w := d.bearerDo("POST", "/api/test", analyst, nil, nil); w.Code != http.StatusForbidden {
		t.Errorf("analyst token of a viewer tests: %d", w.Code)
	}
	d.srv.auth.users.setRole("ana", RoleAnalyst)

	// Wrong tokens from one address: logged, and after 20 the address
	// waits, a right token too.
	d.clock.advance(11 * time.Minute) // a new window
	for i := range tokenFailLimit {
		if w := d.bearerDo("GET", "/api/overview", fmt.Sprintf("ids_WRONG%02d", i), nil, nil); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong token %d: %d", i, w.Code)
		}
	}
	if w := d.bearerDo("GET", "/api/overview", viewer, nil, nil); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "too many wrong tokens") {
		t.Errorf("after 20 wrong tokens: %d %s", w.Code, w.Body)
	}
	d.clock.advance(tokenFailWait + time.Second)
	if w := d.bearerDo("GET", "/api/overview", viewer, nil, nil); w.Code != 200 {
		t.Errorf("after the wait: %d %s", w.Code, w.Body)
	}
	data, _ := os.ReadFile(filepath.Join(d.cfg.StateDir, AuthLogFile))
	if n := strings.Count(string(data), "token refused"); n < tokenFailLimit {
		t.Errorf("%d refused tokens logged", n)
	}
	if strings.Contains(string(data), "WRONG") {
		t.Error("the log holds a token that was tried")
	}

	// An ended token says so.
	d.clock.set(ast.Expires)
	if w := d.bearerDo("GET", "/api/overview", analyst, nil, nil); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "ended on") {
		t.Errorf("ended token: %d %s", w.Code, w.Body)
	}

	// A removed owner's tokens go; a token made before its owner was
	// added does not work for a new user of the same name.
	d.nowClock()
	admin = d.login(t, "admin", d.password)
	bo, err := AddUser(d.cfg.StateDir, "bo", RoleAnalyst)
	if err != nil || bo == "" {
		t.Fatal(err)
	}
	d.clock.set(time.Now().UTC())
	boToken, _ := d.token(t, "bo", "bo", RoleViewer)
	if w := d.postJSON("/api/users", userChange{Action: "remove", Name: "ana", Password: d.password}, admin); w.Code != 200 {
		t.Fatalf("remove ana: %d %s", w.Code, w.Body)
	}
	for _, ti := range d.srv.tokens.all() {
		if ti.Owner == "ana" {
			t.Errorf("ana's token %s is left", ti.Name)
		}
	}
	if w := d.bearerDo("GET", "/api/overview", viewer, nil, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("a removed owner's token: %d", w.Code)
	}
	if err := d.srv.auth.users.remove("bo"); err != nil { // the file keeps bo's token
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	if _, err := AddUser(d.cfg.StateDir, "bo", RoleAnalyst); err != nil {
		t.Fatal(err)
	}
	if w := d.bearerDo("GET", "/api/overview", boToken, nil, nil); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "no longer a user") {
		t.Errorf("the earlier bo's token: %d %s", w.Code, w.Body)
	}
}

// tokenRoutes are the routes an access token may use (choice 5), with the
// least role of each. The list is approved with the plan; a new route
// for tokens changes it here.
var tokenRoutes = map[string]string{
	"GET /api/overview":                     RoleViewer,
	"GET /api/alerts":                       RoleViewer,
	"GET /api/records/{id}":                 RoleViewer,
	"GET /api/rules":                        RoleViewer,
	"GET /api/rules/{id}":                   RoleViewer,
	"GET /api/applications":                 RoleViewer,
	"GET /api/applications/{name}":          RoleViewer,
	"GET /api/applications/{name}/settings": RoleViewer,
	"GET /api/applications/{name}/profile":  RoleViewer,
	"GET /api/engine":                       RoleViewer,
	"GET /api/control":                      RoleViewer,
	"GET /api/changes":                      RoleViewer,
	"GET /api/versions":                     RoleViewer,
	"GET /api/changes/preview":              RoleViewer,
	"GET /api/marks/{id}":                   RoleViewer,
	"GET /api/token":                        RoleViewer,
	"POST /api/changes":                     RoleAnalyst,
	"POST /api/changes/preview":             RoleAnalyst,
	"POST /api/test":                        RoleAnalyst,
	// Part 2 (docs/mcp/development-plan-mcp-2.md), stage 2: the
	// viewer's reads.
	"GET /api/clients":                            RoleViewer,
	"GET /api/clients/{ip}":                       RoleViewer,
	"GET /api/endpoints":                          RoleViewer,
	"GET /api/records-page":                       RoleViewer,
	"GET /api/settings":                           RoleViewer,
	"GET /api/own-rules":                          RoleViewer,
	"GET /api/alerts-out":                         RoleViewer,
	"POST /api/applications/{name}/profile/check": RoleViewer,
	// stage 3: an admin's token reads the admin's lists
	"GET /api/users":     RoleAdmin,
	"GET /api/log":       RoleAdmin,
	"GET /api/proposals": RoleAdmin,
	// stage 5: the assistant's marks
	"POST /api/marks": RoleAnalyst,
	// stage 6: the sandbox, but for which mix is open
	"GET /api/sandbox":                RoleAnalyst,
	"POST /api/sandbox":               RoleAnalyst,
	"GET /api/sandbox/{id}":           RoleAnalyst,
	"PUT /api/sandbox/{id}":           RoleAnalyst,
	"DELETE /api/sandbox/{id}":        RoleAnalyst,
	"GET /api/sandbox/{id}/catalogue": RoleAnalyst,
	"POST /api/sandbox/{id}/rules":    RoleAnalyst,
	"POST /api/sandbox/{id}/run":      RoleAnalyst,
	"POST /api/sandbox/{id}/draft":    RoleAnalyst,
	"GET /api/sandbox/{id}/proposal":  RoleAnalyst,
	"POST /api/sandbox/{id}/propose":  RoleAnalyst,
	"POST /api/sandbox/{id}/trace":    RoleAnalyst,
	// stage 7: the Test tab's examples, the own rule draft, Analyse files
	"GET /api/test":              RoleAnalyst,
	"GET /api/test/files/{name}": RoleAnalyst,
	"GET /api/test/own/{id}":     RoleAnalyst,
	"POST /api/own-rules/draft":  RoleAnalyst,
	"GET /api/analyse":           RoleAnalyst,
	"POST /api/analyse":          RoleAnalyst,
	"POST /api/analyse/stop":     RoleAnalyst,
	"POST /api/analyse/try":      RoleAnalyst,
	// ML stage 8: the Model page (ML11 of docs/ml/development-plan-ml-layer.md)
	"GET /api/model": RoleViewer,
}

// TestTokenRouteList: the routes server.go opens to tokens are exactly
// tokenRoutes.
func TestTokenRouteList(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, m := range regexp.MustCompile(`mux\.Handle\("([A-Z]+ [^"]+)", s\.tokenAPI\(Role(\w+),`).FindAllStringSubmatch(string(src), -1) {
		got[m[1]] = strings.ToLower(m[2])
	}
	for route, least := range tokenRoutes {
		if got[route] != least {
			t.Errorf("%s: server.go gives tokens %q, want %q", route, got[route], least)
		}
	}
	for route := range got {
		if _, ok := tokenRoutes[route]; !ok {
			t.Errorf("%s is open to tokens, but not in the approved list", route)
		}
	}
	// Of the 63 API routes, 52 are open to tokens and 11 stay a person's
	// (MA8 of docs/mcp/development-plan-mcp-2.md, and choosing the open
	// mix, note 6 there).
	people := regexp.MustCompile(`mux\.Handle\("[A-Z]+ /api/[^"]*", s\.requireAPI\(`).FindAllString(string(src), -1)
	if len(got) != 52 || len(people) != 11 {
		t.Errorf("%d routes open to tokens and %d a person's, want 52 and 11", len(got), len(people))
	}
}

// TestTokenRoutes (choice 5): every route with a viewer's and an
// analyst's token: the listed ones by the token's role, every other one
// refused.
func TestTokenRoutes(t *testing.T) {
	dir := t.TempDir()
	sampleRecords(t, dir)
	d := newDashboard(t, dir)
	d.srv.test = newTestTester(t, crsFirst)
	d.nowClock()
	tokens := map[string]string{}
	for _, role := range tokenRoles {
		tokens[role], _ = d.token(t, "admin", role, role)
	}
	// The concrete paths of routeCases that are token routes.
	open := map[string]string{
		"GET /api/users": "GET /api/users", "GET /api/log": "GET /api/log", "GET /api/proposals": "GET /api/proposals",
		"GET /api/overview": "GET /api/overview", "GET /api/alerts": "GET /api/alerts", "GET /api/records/a": "GET /api/records/{id}",
		"GET /api/rules": "GET /api/rules", "GET /api/rules/942100": "GET /api/rules/{id}", "GET /api/applications": "GET /api/applications",
		"GET /api/applications/none": "GET /api/applications/{name}", "GET /api/applications/shop/settings": "GET /api/applications/{name}/settings",
		"GET /api/applications/shop/profile": "GET /api/applications/{name}/profile", "GET /api/engine": "GET /api/engine", "GET /api/model": "GET /api/model",
		"GET /api/control": "GET /api/control", "GET /api/changes?object=global": "GET /api/changes", "GET /api/versions": "GET /api/versions",
		"GET /api/changes/preview?object=global": "GET /api/changes/preview", "GET /api/marks/a": "GET /api/marks/{id}",
		"GET /api/token": "GET /api/token", "POST /api/changes": "POST /api/changes", "POST /api/test": "POST /api/test",
		"POST /api/changes/preview": "POST /api/changes/preview",
		"GET /api/clients":          "GET /api/clients", "GET /api/endpoints": "GET /api/endpoints", "GET /api/records-page": "GET /api/records-page",
		"GET /api/settings": "GET /api/settings", "GET /api/own-rules": "GET /api/own-rules", "GET /api/alerts-out": "GET /api/alerts-out",
		"POST /api/applications/shop/profile/check": "POST /api/applications/{name}/profile/check",
		"GET /api/clients/c-0000000000":             "GET /api/clients/{ip}",
		"GET /api/clients/203.0.113.1":              "GET /api/clients/{ip}",
		"POST /api/marks":                           "POST /api/marks",
		"GET /api/sandbox":                          "GET /api/sandbox", "POST /api/sandbox": "POST /api/sandbox",
		"GET /api/sandbox/abc": "GET /api/sandbox/{id}", "PUT /api/sandbox/abc": "PUT /api/sandbox/{id}",
		"DELETE /api/sandbox/abc": "DELETE /api/sandbox/{id}", "GET /api/sandbox/abc/catalogue": "GET /api/sandbox/{id}/catalogue",
		"POST /api/sandbox/abc/rules": "POST /api/sandbox/{id}/rules", "POST /api/sandbox/abc/run": "POST /api/sandbox/{id}/run",
		"POST /api/sandbox/abc/draft": "POST /api/sandbox/{id}/draft", "GET /api/sandbox/abc/proposal": "GET /api/sandbox/{id}/proposal",
		"POST /api/sandbox/abc/propose": "POST /api/sandbox/{id}/propose", "POST /api/sandbox/abc/trace": "POST /api/sandbox/{id}/trace",
		"GET /api/test": "GET /api/test", "GET /api/test/files/920100": "GET /api/test/files/{name}",
		"GET /api/test/own/abc": "GET /api/test/own/{id}", "POST /api/own-rules/draft": "POST /api/own-rules/draft",
		"GET /api/analyse": "GET /api/analyse", "POST /api/analyse": "POST /api/analyse",
		"POST /api/analyse/stop": "POST /api/analyse/stop", "POST /api/analyse/try": "POST /api/analyse/try",
	}
	seen := map[string]bool{}
	for _, tc := range routeCases {
		key := tc.method + " " + tc.path
		route, isOpen := open[key]
		for _, role := range tokenRoles {
			d.clock.advance(time.Second) // within the limit of requests
			w := d.bearerDo(tc.method, tc.path, tokens[role], nil, nil)
			switch {
			case !isOpen && w.Code != http.StatusForbidden:
				t.Errorf("%s with a %s token: %d, want 403", key, role, w.Code)
			case !isOpen && strings.HasPrefix(tc.path, "/api/") && !strings.Contains(w.Body.String(), "access token can't use this"):
				t.Errorf("%s with a %s token: %s", key, role, w.Body)
			case isOpen && (w.Code == http.StatusForbidden) == allows(role, tokenRoutes[route]):
				t.Errorf("%s with a %s token: %d %s", key, role, w.Code, w.Body)
			case isOpen && w.Code == http.StatusUnauthorized:
				t.Errorf("%s with a %s token: 401 %s", key, role, w.Body)
			}
		}
		if isOpen {
			seen[route] = true
		}
	}
	for route := range tokenRoutes {
		if !seen[route] {
			t.Errorf("%s is not among routeCases", route)
		}
	}
}

// TestTokenChanges (MC3, MC4, choice 10): a token proposes for an
// application and takes back only its own proposals; via is in the
// proposal and the change log; a broad change needs broad: true; the
// limits of proposals.
func TestTokenChanges(t *testing.T) {
	d, _, _ := controlDashboard(t)
	d.nowClock()
	admin := d.login(t, "admin", d.password)
	analyst, ast := d.token(t, "ana", "claude", RoleAnalyst)
	viewer, _ := d.token(t, "ana", "reader", RoleViewer)
	post := func(token string, cr changeRequest) *httptest.ResponseRecorder {
		d.clock.advance(time.Second)
		return d.bearerDo("POST", "/api/changes", token, cr, nil)
	}
	narrow := func() *pendingChange {
		return &pendingChange{Kind: kindException, Exception: &profile.Exception{Rule: 942100, Off: true, Paths: []string{"/search"}}, Reason: "the search box"}
	}
	app := "app:csic-shop"

	if w := post(viewer, changeRequest{Action: "add", Object: app, Change: narrow()}); w.Code != http.StatusForbidden {
		t.Errorf("viewer token proposes: %d %s", w.Code, w.Body)
	}
	// What the request says of via, its token or broad is not kept.
	ch := narrow()
	ch.Via, ch.TokenID, ch.Broad, ch.User = "someone", "x", true, "admin"
	w := post(analyst, changeRequest{Action: "add", Object: app, Change: ch})
	var p pendingChange
	decode(t, w, &p)
	if w.Code != 200 || !p.Proposal || p.User != "ana" || p.Via != "claude" || p.TokenID != ast.ID || p.Broad {
		t.Fatalf("token's proposal: %d %s", w.Code, w.Body)
	}

	// A broad change needs broad: true, and is marked.
	off := &pendingChange{Kind: kindRuleOff, Rule: 930100, Reason: "files"}
	if w := post(analyst, changeRequest{Action: "add", Object: app, Change: off}); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "broad: true") {
		t.Errorf("broad without broad: %d %s", w.Code, w.Body)
	}
	w = post(analyst, changeRequest{Action: "add", Object: app, Change: off, Broad: true})
	var broad pendingChange
	decode(t, w, &broad)
	if w.Code != 200 || !broad.Broad {
		t.Errorf("broad: %d %s", w.Code, w.Body)
	}

	// An analyst's changes only, an own rule with the form only; never
	// apply or turn down.
	for _, cr := range []changeRequest{
		{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindOwnRuleAdd, Text: `SecRule ARGS "@contains x" "id:1000,phase:2,pass,msg:'x'"`}},
		{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindExclude, Rule: 942100, Reason: "x"}},
		{Action: "add", Object: app, Change: &pendingChange{Kind: kindMode, Mode: "alert"}},
		{Action: "apply", Object: app, Reason: "x"},
		{Action: "turn_down", Object: app, ID: p.ID, Reason: "x"},
	} {
		if w := post(analyst, cr); w.Code != http.StatusForbidden {
			t.Errorf("token %s %s: %d %s", cr.Action, cr.Object, w.Code, w.Body)
		}
	}

	// It takes back only its own proposals: not the admin's change, not
	// another token's.
	var own pendingChange
	decode(t, d.postJSON("/api/changes", changeRequest{Action: "add", Object: app, Change: &pendingChange{Kind: kindMode, Mode: "alert"}}, admin), &own)
	other, _ := d.token(t, "ana", "other", RoleAnalyst)
	for _, id := range []string{own.ID} {
		if w := post(analyst, changeRequest{Action: "drop", Object: app, ID: id}); w.Code != http.StatusForbidden {
			t.Errorf("token drops the admin's change: %d", w.Code)
		}
	}
	if w := post(other, changeRequest{Action: "drop", Object: app, ID: p.ID}); w.Code != http.StatusForbidden {
		t.Errorf("another token drops claude's proposal: %d", w.Code)
	}
	if w := post(analyst, changeRequest{Action: "drop", Object: app, ID: broad.ID}); w.Code != 200 {
		t.Errorf("token drops its own: %d %s", w.Code, w.Body)
	}

	// The change log says via which token.
	var got []string
	for _, c := range changes(t, d.cfg.StateDir) {
		got = append(got, c.Action+"/"+c.Via)
	}
	if want := "change_proposed/claude,change_proposed/claude,change_added/,change_dropped/claude"; strings.Join(got, ",") != want {
		t.Errorf("change log: %s", strings.Join(got, ","))
	}

	// The limit of proposals an hour: a change that is refused gives its
	// use back.
	d.srv.tokens.buckets[ast.ID].proposals.level = 1
	bad := &pendingChange{Kind: kindException, Exception: &profile.Exception{Rule: 1, Off: true, Paths: []string{"/x"}}, Reason: "no such rule"}
	if w := post(analyst, changeRequest{Action: "add", Object: app, Change: bad}); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("a rule that does not exist: %d %s", w.Code, w.Body)
	}
	d.srv.tokens.buckets[ast.ID].proposals.last = d.clock.now() // no refill
	if w := post(analyst, changeRequest{Action: "add", Object: app, Change: &pendingChange{Kind: kindRuleSkip, Rule: 942100, Targets: []string{"ARGS:id"}, Reason: "ids"}}); w.Code != 200 {
		t.Errorf("the use given back: %d %s", w.Code, w.Body)
	}
	w = post(analyst, changeRequest{Action: "add", Object: app, Change: narrow()})
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "20 proposals an hour") {
		t.Errorf("past the limit: %d %s %v", w.Code, w.Body, w.Header())
	}

	// At most maxTokenPending wait.
	defer func(n int) { maxTokenPending = n }(maxTokenPending)
	maxTokenPending = 2
	d.srv.tokens.buckets[ast.ID].proposals.level = 20
	if w := post(analyst, changeRequest{Action: "add", Object: app, Change: narrow()}); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "wait already") {
		t.Errorf("past the pending limit: %d %s", w.Code, w.Body)
	}
}

// TestTokenLimits (choice 9): requests a minute, and previews and tests
// an hour.
func TestTokenLimits(t *testing.T) {
	d, _, _ := controlDashboard(t)
	d.srv.test = newTestTester(t, crsFirst)
	d.nowClock()
	secret, st := d.token(t, "ana", "claude", RoleAnalyst)
	for i := range 20 {
		if w := d.bearerDo("GET", "/api/token", secret, nil, nil); w.Code != 200 {
			t.Fatalf("request %d: %d", i+1, w.Code)
		}
	}
	w := d.bearerDo("GET", "/api/token", secret, nil, nil)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), "120 requests a minute") {
		t.Errorf("21st request: %d %s %v", w.Code, w.Body, w.Header())
	}
	// A login is not limited.
	session := d.login(t, "admin", d.password)
	for range 30 {
		if w := d.do("GET", "/api/overview", nil, session); w.Code != 200 {
			t.Fatalf("login: %d", w.Code)
		}
	}
	d.clock.advance(time.Minute)
	d.srv.tokens.buckets[st.ID].heavy.level = 0
	d.srv.tokens.buckets[st.ID].heavy.last = d.clock.now()
	for _, tc := range []struct{ method, path string }{{"GET", "/api/changes/preview?object=app:csic-shop"}, {"POST", "/api/test"}} {
		w := d.bearerDo(tc.method, tc.path, secret, nil, nil)
		if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "60 previews and tests an hour") {
			t.Errorf("%s past the limit: %d %s", tc.path, w.Code, w.Body)
		}
	}
	d.clock.advance(time.Minute)
	if w := d.bearerDo("GET", "/api/changes/preview?object=app:csic-shop", secret, nil, nil); w.Code != 200 {
		t.Errorf("a preview a minute later: %d %s", w.Code, w.Body)
	}
}

// TestLogPageKnowsEveryKind: the Log page offers every kind the log's API
// takes, the token actions among them, and the API takes every one the
// page offers.
func TestLogPageKnowsEveryKind(t *testing.T) {
	src, err := os.ReadFile("web/static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(src), "async function logPage()")
	j := strings.Index(string(src[i:]), "];")
	offered := map[string]bool{}
	for _, m := range regexp.MustCompile(`\["([a-z_]*)", "`).FindAllStringSubmatch(string(src[i:i+j]), -1) {
		offered[m[1]] = true
	}
	for _, k := range logKinds {
		if !offered[k] {
			t.Errorf("the Log page does not offer %q", k)
		}
	}
	for k := range offered {
		if !slices.Contains(logKinds, k) {
			t.Errorf("the Log page offers %q, which the API refuses", k)
		}
	}
}

// TestAdminToken (MA1, MA3, MA7 of docs/mcp/development-plan-mcp-2.md): an
// admin's token reads the admin's lists and proposes what an admin may
// change, the settings for every application and an undo too, but every
// change waits as a proposal; it never applies or turns down, never
// proposes where alerts go or what is kept, and never a rule's text. Its
// role drops with its owner's.
func TestAdminToken(t *testing.T) {
	d, _, _ := controlDashboard(t)
	d.nowClock()
	admin := d.login(t, "admin", d.password)
	tok, st := d.token(t, "admin", "claude-admin", RoleAdmin)
	analyst, _ := d.token(t, "ana", "claude", RoleAnalyst)
	post := func(token, path string, body any) *httptest.ResponseRecorder {
		d.clock.advance(time.Second)
		return d.bearerDo("POST", path, token, body, nil)
	}
	app := "app:csic-shop"

	// The admin's lists, with addresses as pseudonyms.
	for _, path := range []string{"/api/users", "/api/log", "/api/proposals"} {
		d.clock.advance(time.Second)
		w := d.bearerDo("GET", path, tok, nil, nil)
		if w.Code != 200 || strings.Contains(w.Body.String(), "192.0.2.1") {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
		d.clock.advance(time.Second)
		if w := d.bearerDo("GET", path, analyst, nil, nil); w.Code != http.StatusForbidden {
			t.Errorf("%s with an analyst's token: %d", path, w.Code)
		}
	}

	// An application's mode and a rule off for every application: broad,
	// so with broad: true, and proposals.
	mode := &pendingChange{Kind: kindMode, Mode: "alert", Reason: "the alerts are checked daily now"}
	if w := post(tok, "/api/changes", changeRequest{Action: "add", Object: app, Change: mode}); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "broad: true") {
		t.Errorf("mode without broad: %d %s", w.Code, w.Body)
	}
	var p pendingChange
	w := post(tok, "/api/changes", changeRequest{Action: "add", Object: app, Change: mode, Broad: true})
	decode(t, w, &p)
	if w.Code != 200 || !p.Proposal || !p.Broad || p.Via != "claude-admin" || p.TokenID != st.ID || p.User != "admin" {
		t.Fatalf("mode: %d %s", w.Code, w.Body)
	}
	w = post(tok, "/api/changes", changeRequest{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindExclude, Rule: 930100, Reason: "x"}, Broad: true})
	decode(t, w, &p)
	if w.Code != 200 || !p.Proposal {
		t.Errorf("exclude: %d %s", w.Code, w.Body)
	}
	// An own rule with the form, from an analyst's token too.
	form := &ownForm{Msg: "the admin page", Severity: "CRITICAL", Conditions: []ownCondition{{Place: "REQUEST_FILENAME", Test: "contains", Value: "/admin"}}}
	for _, token := range []string{tok, analyst} {
		w := post(token, "/api/changes", changeRequest{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindOwnRuleAdd, Own: form, Reason: "x"}})
		decode(t, w, &p)
		if w.Code != 200 || !p.Proposal {
			t.Errorf("own rule with the form: %d %s", w.Code, w.Body)
		}
	}

	// Never: where alerts go, what is kept, a rule's text, apply, turn down.
	for _, cr := range []changeRequest{
		{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindRecords, Records: &recordSettings{MaxFileMB: 10, KeepFiles: 10, FullRequests: true}}, Broad: true},
		{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindLive, Live: &liveSettings{Workers: 2}}, Broad: true},
		{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindAlertsRemove, Name: "siem"}, Broad: true},
		{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindOwnRuleAdd, Text: `SecRule ARGS "@contains x" "id:1000,phase:2,pass,ctl:ruleEngine=Off"`}},
		{Action: "apply", Object: app, Reason: "x"},
		{Action: "turn_down", Object: app, ID: p.ID, Reason: "x"},
	} {
		if w := post(tok, "/api/changes", cr); w.Code != http.StatusForbidden {
			t.Errorf("admin's token %s %+v: %d %s", cr.Action, cr.Change, w.Code, w.Body)
		}
	}
	// The preview of one change for every application: an admin's token
	// only.
	exclude := changeRequest{Object: objectGlobal, Change: &pendingChange{Kind: kindExclude, Rule: 942100, Reason: "x"}}
	if w := post(tok, "/api/changes/preview", exclude); w.Code != 200 {
		t.Errorf("admin's token previews for every application: %d %s", w.Code, w.Body)
	}
	if w := post(analyst, "/api/changes/preview", exclude); w.Code != http.StatusForbidden {
		t.Errorf("analyst's token previews for every application: %d %s", w.Code, w.Body)
	}

	// An undo becomes a proposal of the restore.
	w = d.postJSON("/api/changes", changeRequest{Action: "apply", Object: app, Reason: "the person applies"}, admin)
	var a applied
	decode(t, w, &a)
	if w.Code != 200 || a.Version.ID == "" {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	w = post(tok, "/api/changes", changeRequest{Action: "undo", Version: a.Version.ID, Reason: "alert mode made too many alerts"})
	decode(t, w, &p)
	if w.Code != 200 || !p.Proposal || p.Kind != kindRestore || p.Via != "claude-admin" || p.Reason != "alert mode made too many alerts" {
		t.Errorf("undo: %d %s", w.Code, w.Body)
	}
	if w := post(analyst, "/api/changes", changeRequest{Action: "undo", Version: a.Version.ID, Reason: "x"}); w.Code != http.StatusForbidden {
		t.Errorf("analyst's token undoes: %d %s", w.Code, w.Body)
	}

	// The owner made an analyst: the token is an analyst's.
	if _, err := AddUser(d.cfg.StateDir, "bo", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	// bo is added at the real time, which runs ahead of the test's clock
	// in a slow run, such as under the race detector.
	d.nowClock()
	boToken, _ := d.token(t, "bo", "bo-admin", RoleAdmin)
	if err := d.srv.auth.users.setRole("bo", RoleAnalyst); err != nil {
		t.Fatal(err)
	}
	if w := post(boToken, "/api/changes", changeRequest{Action: "add", Object: objectGlobal, Change: &pendingChange{Kind: kindExclude, Rule: 930100, Reason: "x"}, Broad: true}); w.Code != http.StatusForbidden {
		t.Errorf("a demoted owner's token: %d %s", w.Code, w.Body)
	}
}
