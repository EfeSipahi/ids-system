package dashboard

// Access tokens (MC2, MC10 of docs/mcp/development-plan-mcp.md): a key a
// program, ids-mcp, sends as "Authorization: Bearer" in place of a login.
// A token belongs to a user, has a name, a role no higher than its owner's
// and at most analyst (MC3), an end, and can be revoked. Only a hash of it
// is kept. It works only on the routes the MCP server needs, and has
// limits of its own.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	buildversion "github.com/EfeSipahi/ids-system/internal/version"
)

// TokensFile is the file in the state folder that holds the access
// tokens: their hashes, never the tokens.
const TokensFile = "tokens.json"

// tokensLockFile is taken by every change of TokensFile.
const tokensLockFile = "tokens.lock"

// tokenPrefix starts every token, so that secret scanners can find a
// token that leaked (choice 1).
const tokenPrefix = "ids_"

// The change log's actions of tokens.
const (
	actionTokenCreated = "token_created"
	actionTokenRevoked = "token_revoked"
)

// tokenDays are the lives a token may have, in days (MC10); an admin's
// token lives 7 or 30 days (MA1 of docs/mcp/development-plan-mcp-2.md).
var (
	tokenDays      = []int{7, 30, 90}
	adminTokenDays = []int{7, 30}
)

// tokenRoles are the roles a token may have. An admin's token reads what
// an admin reads and proposes what an admin may change, but every change
// it adds waits as a proposal: no token applies, undoes or turns a
// proposal down (MA1, MA2).
var tokenRoles = []string{RoleViewer, RoleAnalyst, RoleAdmin}

// tokenNeverKinds are the kinds no token proposes, even an admin's: where
// alerts are sent and what the records and the live input keep decide
// what leaves the machine (MA3).
var tokenNeverKinds = []string{kindAlertsDestination, kindAlertsRemove, kindAlertsSection, kindRecords, kindLive}

const (
	// maxTokensPerUser is the most tokens, ended ones included, one user
	// may have.
	maxTokensPerUser = 20
	// tokenKeptAfterEnd is how long an ended token stays listed, so its
	// owner sees why a program stopped working.
	tokenKeptAfterEnd = 30 * 24 * time.Hour
)

var validTokenName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,40}$`)

// storedToken is one token as written to the file.
type storedToken struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Owner string `json:"owner"`
	Role  string `json:"role"`
	// SHA256 is the hash of the token, in hex.
	SHA256  string    `json:"sha256"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	// Addresses is whether the token sees clients' addresses rather than
	// pseudonyms (MC6).
	Addresses bool `json:"addresses,omitempty"`
}

type tokensFile struct {
	Tokens []storedToken `json:"tokens"`
}

// tokens reads and changes the tokens file, and keeps in memory what a
// token did lately: its last use, its limits, and the failed tries of each
// address.
type tokens struct {
	path string
	lock string
	now  func() time.Time

	mu      sync.Mutex
	list    []storedToken
	modTime time.Time
	size    int64
	used    map[string]tokenUse
	buckets map[string]*tokenBuckets
	failed  map[string]*tokenFailures
}

// tokenUse is a token's last use.
type tokenUse struct {
	Time time.Time
	IP   string
}

func openTokens(stateDir string, now func() time.Time) (*tokens, error) {
	t := &tokens{
		path: filepath.Join(stateDir, TokensFile), lock: filepath.Join(stateDir, tokensLockFile), now: now,
		used: map[string]tokenUse{}, buckets: map[string]*tokenBuckets{}, failed: map[string]*tokenFailures{},
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.reloadLocked(); err != nil {
		return nil, err
	}
	return t, nil
}

// reloadLocked reads the file when it changed since the last read.
func (t *tokens) reloadLocked() (bool, error) {
	info, err := os.Stat(t.path)
	if errors.Is(err, os.ErrNotExist) {
		changed := len(t.list) > 0
		t.list, t.modTime, t.size = nil, time.Time{}, 0
		return changed, nil
	}
	if err != nil {
		return false, err
	}
	if info.ModTime().Equal(t.modTime) && info.Size() == t.size {
		return false, nil
	}
	data, err := os.ReadFile(t.path)
	if err != nil {
		return false, err
	}
	var f tokensFile
	if err := json.Unmarshal(data, &f); err != nil {
		return false, fmt.Errorf("%s: %w", t.path, err)
	}
	t.list, t.modTime, t.size = f.Tokens, info.ModTime(), info.Size()
	return true, nil
}

// update lets edit change the list under the file's lock and writes it,
// leaving out tokens ended long ago.
func (t *tokens) update(edit func(list []storedToken) ([]storedToken, error)) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	lock, err := lockFile(t.lock, true)
	if err != nil {
		return err
	}
	defer unlockFile(lock)
	t.modTime, t.size = time.Time{}, 0
	if _, err := t.reloadLocked(); err != nil {
		return err
	}
	list, err := edit(slices.Clone(t.list))
	if err != nil {
		return err
	}
	now := t.now()
	list = slices.DeleteFunc(list, func(st storedToken) bool { return now.Sub(st.Expires) > tokenKeptAfterEnd })
	data, err := json.MarshalIndent(tokensFile{Tokens: list}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(t.path), ".tokens-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// CreateTemp makes the file readable by its owner only (0600).
	if err := os.Rename(tmp.Name(), t.path); err != nil {
		return err
	}
	t.list = list
	t.modTime, t.size = time.Time{}, 0
	return nil
}

func tokenHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// make makes a token for owner, whose role is ownerRole, and returns it
// with the token itself, which is shown once and kept nowhere.
func (t *tokens) make(owner, ownerRole, name, role string, days int, addresses bool) (string, storedToken, error) {
	switch {
	case !validTokenName.MatchString(name):
		return "", storedToken{}, fmt.Errorf("name %q: use 1 to 40 letters, digits, '.', '_' or '-'", name)
	case !slices.Contains(tokenRoles, role):
		return "", storedToken{}, fmt.Errorf("role %q: a token is a viewer, an analyst or an admin", role)
	case !allows(ownerRole, role):
		return "", storedToken{}, fmt.Errorf("a token's role can't be above yours, %s", ownerRole)
	case !slices.Contains(tokenDays, days):
		return "", storedToken{}, fmt.Errorf("a token lasts 7, 30 or 90 days, not %d", days)
	case role == RoleAdmin && !slices.Contains(adminTokenDays, days):
		return "", storedToken{}, fmt.Errorf("an admin's token lasts 7 or 30 days, not %d", days)
	}
	secret := tokenPrefix + rand.Text()
	now := t.now().UTC()
	st := storedToken{
		ID: strings.ToLower(rand.Text()[:12]), Name: name, Owner: owner, Role: role, SHA256: tokenHash(secret),
		Created: now, Expires: now.Add(time.Duration(days) * 24 * time.Hour), Addresses: addresses,
	}
	err := t.update(func(list []storedToken) ([]storedToken, error) {
		mine := 0
		for _, x := range list {
			if x.Owner != owner {
				continue
			}
			mine++
			if x.Name == name && now.Before(x.Expires) {
				return nil, fmt.Errorf("you have a token %q already; give another name, or revoke it first", name)
			}
		}
		if mine >= maxTokensPerUser {
			return nil, fmt.Errorf("you have %d tokens; revoke some first", maxTokensPerUser)
		}
		return append(list, st), nil
	})
	if err != nil {
		return "", storedToken{}, err
	}
	return secret, st, nil
}

var errNoToken = errors.New("no such token")

// revoke takes a token out. who may revoke only their own tokens, unless
// admin.
func (t *tokens) revoke(id, who string, admin bool) (storedToken, error) {
	var gone storedToken
	err := t.update(func(list []storedToken) ([]storedToken, error) {
		i := slices.IndexFunc(list, func(x storedToken) bool { return x.ID == id })
		if i < 0 || (!admin && list[i].Owner != who) {
			return nil, errNoToken
		}
		gone = list[i]
		return slices.Delete(list, i, i+1), nil
	})
	if err == nil {
		t.mu.Lock()
		delete(t.used, id)
		delete(t.buckets, id)
		t.mu.Unlock()
	}
	return gone, err
}

// removeOwner takes out every token of a user who is removed, and returns
// how many.
func (t *tokens) removeOwner(owner string) (int, error) {
	n := 0
	err := t.update(func(list []storedToken) ([]storedToken, error) {
		kept := list[:0]
		for _, x := range list {
			if x.Owner == owner {
				n++
				continue
			}
			kept = append(kept, x)
		}
		return kept, nil
	})
	return n, err
}

// find returns the stored token whose hash is that of secret.
func (t *tokens) find(secret string) (storedToken, bool) {
	h := tokenHash(secret)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reloadLocked()
	for _, st := range t.list {
		if st.SHA256 == h {
			return st, true
		}
	}
	return storedToken{}, false
}

// all returns every token, newest first, with its last use.
func (t *tokens) all() []tokenInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reloadLocked()
	now := t.now()
	out := make([]tokenInfo, 0, len(t.list))
	for _, st := range t.list {
		ti := tokenInfo{ID: st.ID, Name: st.Name, Owner: st.Owner, Role: st.Role, Created: st.Created, Expires: st.Expires,
			Addresses: st.Addresses, Ended: !now.Before(st.Expires)}
		if u, ok := t.used[st.ID]; ok {
			ti.LastUsed, ti.LastIP = u.Time, u.IP
		}
		out = append(out, ti)
	}
	slices.SortFunc(out, func(a, b tokenInfo) int { return b.Created.Compare(a.Created) })
	return out
}

// tokenInfo is what the Account and Users pages show of a token: never
// the token or its hash.
type tokenInfo struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Owner     string    `json:"owner"`
	Role      string    `json:"role"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	Addresses bool      `json:"addresses"`
	Ended     bool      `json:"ended"`
	LastUsed  time.Time `json:"last_used,omitzero"`
	LastIP    string    `json:"last_ip,omitempty"`
}

// ---- The limits (choice 9) ----

// A rateBucket refills rate uses a second up to size; each use takes one.
type rateBucket struct {
	level float64
	last  time.Time
}

// take takes one use, or returns how long to wait for one.
func (b *rateBucket) take(now time.Time, size, rate float64) time.Duration {
	if b.last.IsZero() {
		b.level = size
	} else {
		b.level = min(size, b.level+now.Sub(b.last).Seconds()*rate)
	}
	b.last = now
	if b.level >= 1 {
		b.level--
		return 0
	}
	return time.Duration((1 - b.level) / rate * float64(time.Second))
}

// tokenBuckets are one token's limits.
type tokenBuckets struct {
	requests, heavy, proposals, marks, analyses rateBucket
}

// The limits of a token (choice 9): 120 requests a minute, at most 20 at
// once; 60 previews and tests an hour; 20 proposals an hour.
type tokenLimit int

const (
	limitRequests tokenLimit = iota
	limitHeavy
	limitProposals
	// limitMarks: 20 mark actions an hour (MA4).
	limitMarks
	// limitAnalyses: 6 analyses of request files an hour (MA6).
	limitAnalyses
)

// maxTokenPending is the most proposals made with one token that may
// wait at a time. Tests lower it.
var maxTokenPending = 50

func (t *tokens) take(id string, which tokenLimit) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.buckets[id]
	if b == nil {
		b = &tokenBuckets{}
		t.buckets[id] = b
	}
	now := t.now()
	switch which {
	case limitHeavy:
		return b.heavy.take(now, 60, 60.0/3600)
	case limitProposals:
		return b.proposals.take(now, 20, 20.0/3600)
	case limitMarks:
		return b.marks.take(now, 20, 20.0/3600)
	case limitAnalyses:
		return b.analyses.take(now, 6, 6.0/3600)
	default:
		return b.requests.take(now, 20, 2)
	}
}

// giveBack returns one use of a limit, taken by a request that did
// nothing.
func (t *tokens) giveBack(id string, which tokenLimit) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.buckets[id]
	if b == nil {
		return
	}
	switch which {
	case limitHeavy:
		b.heavy.level = min(60, b.heavy.level+1)
	case limitProposals:
		b.proposals.level = min(20, b.proposals.level+1)
	case limitMarks:
		b.marks.level = min(20, b.marks.level+1)
	case limitAnalyses:
		b.analyses.level = min(6, b.analyses.level+1)
	default:
		b.requests.level = min(20, b.requests.level+1)
	}
}

// ---- Failed tries (choice 8) ----

// After tokenFailLimit failed tries from one address within
// tokenFailWindow, the address waits tokenFailWait.
const (
	tokenFailLimit  = 20
	tokenFailWindow = 10 * time.Minute
	tokenFailWait   = 10 * time.Minute
	// maxFailedAddresses bounds the addresses kept, so that tries from
	// many addresses can't fill the memory.
	maxFailedAddresses = 10_000
)

type tokenFailures struct {
	count int
	first time.Time
	until time.Time
}

// waiting returns how long ip must still wait.
func (t *tokens) waiting(ip string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.failed[ip]
	if f == nil {
		return 0
	}
	return max(0, f.until.Sub(t.now()))
}

// fail counts a failed try from ip.
func (t *tokens) fail(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	f := t.failed[ip]
	if f == nil || now.Sub(f.first) > tokenFailWindow && now.After(f.until) {
		if f == nil && len(t.failed) >= maxFailedAddresses {
			for k, old := range t.failed {
				if now.After(old.until) {
					delete(t.failed, k)
				}
			}
			if len(t.failed) >= maxFailedAddresses {
				return
			}
		}
		f = &tokenFailures{first: now}
		t.failed[ip] = f
	}
	f.count++
	if f.count >= tokenFailLimit {
		f.until = now.Add(tokenFailWait)
	}
}

// ---- Who a request is from ----

// requester is who a request of the API is from: a user with a login, or
// a token, which acts for its owner.
type requester struct {
	User string
	Role string
	// Token is the token used, or nil for a login.
	Token *storedToken
}

// via is the token's name, which the change log and the proposals show,
// or "" for a login.
func (q requester) via() string {
	if q.Token == nil {
		return ""
	}
	return q.Token.Name
}

type requesterKey struct{}

// who returns who a request is from. requireAPI and tokenAPI find it once;
// a handler without them finds the login.
func (s *Server) who(r *http.Request) requester {
	if q, ok := r.Context().Value(requesterKey{}).(requester); ok {
		return q
	}
	user := s.auth.user(sessionToken(r))
	return requester{User: user, Role: s.auth.users.role(user)}
}

// bearer reports whether a request carries an Authorization header, and
// the token of a Bearer one.
func bearer(r *http.Request) (secret string, has bool) {
	h := r.Header.Values("Authorization")
	if len(h) == 0 {
		return "", false
	}
	if len(h) > 1 {
		return "", true
	}
	scheme, value, ok := strings.Cut(h[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", true
	}
	return strings.TrimSpace(value), true
}

// tokenRequester finds the token of a request that has one. On failure it
// returns the status and the message to answer.
func (s *Server) tokenRequester(r *http.Request, secret string) (requester, int, string) {
	ip := clientIP(r)
	if wait := s.tokens.waiting(ip); wait > 0 {
		return requester{}, http.StatusTooManyRequests, "too many wrong tokens from this address; try again in " + waitText(int(wait.Seconds())+1)
	}
	refuse := func(owner, why string) (requester, int, string) {
		s.tokens.fail(ip)
		s.auth.write(owner, "token refused: "+why, ip)
		return requester{}, http.StatusUnauthorized, why
	}
	if secret == "" || !strings.HasPrefix(secret, tokenPrefix) || len(secret) > 128 {
		return refuse("", "give an access token as Authorization: Bearer ids_…; make one on the Account page")
	}
	st, ok := s.tokens.find(secret)
	if !ok {
		return refuse("", "this token is not known: it was revoked, or never made")
	}
	now := s.now()
	if !now.Before(st.Expires) {
		return refuse(st.Owner, fmt.Sprintf("the token %q ended on %s; make a new one on the Account page", st.Name, st.Expires.UTC().Format("2 January 2006 15:04 UTC")))
	}
	ownerRole := s.auth.users.role(st.Owner)
	// A token made before its owner was added belongs to an earlier
	// user of the same name.
	if ownerRole == "" || st.Created.Before(s.auth.users.created(st.Owner)) {
		return refuse(st.Owner, fmt.Sprintf("the token's owner %q is no longer a user", st.Owner))
	}
	role := st.Role
	if !allows(ownerRole, role) {
		role = ownerRole
	}
	s.tokens.mu.Lock()
	s.tokens.used[st.ID] = tokenUse{Time: now, IP: ip}
	s.tokens.mu.Unlock()
	return requester{User: st.Owner, Role: role, Token: &st}, 0, ""
}

// tokenAPI is requireAPI for a route an access token may use too (choice
// 5). A token also has its limit of requests.
func (s *Server) tokenAPI(least string, h func(http.ResponseWriter, *http.Request)) http.Handler {
	return s.api(least, true, h)
}

func (s *Server) api(least string, tokensToo bool, h func(http.ResponseWriter, *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q requester
		if secret, has := bearer(r); has {
			var status int
			var msg string
			if q, status, msg = s.tokenRequester(r, secret); status != 0 {
				writeJSON(w, status, map[string]string{"error": msg})
				return
			}
			if !tokensToo {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "an access token can't use this; it is for the dashboard's pages, after logging in"})
				return
			}
			if !allows(q.Role, least) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "the token's role, " + q.Role + ", can't do this; it needs " + least})
				return
			}
			if !s.tokenLimit(w, q, limitRequests) {
				return
			}
		} else {
			q.User = s.auth.user(sessionToken(r))
			if q.User == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "login required"})
				return
			}
			q.Role = s.auth.users.role(q.User)
			if !allows(q.Role, least) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "your role can't do this; it needs " + least})
				return
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), requesterKey{}, q))
		if q.Token != nil {
			// A token sees the answer through the view (view.go, MC6).
			s.serveView(w, r, q, h)
			return
		}
		h(w, r)
	})
}

// tokenLimit takes one use of a limit of the request's token, if it has
// one; at the limit it answers 429 and returns false.
func (s *Server) tokenLimit(w http.ResponseWriter, q requester, which tokenLimit) bool {
	if q.Token == nil {
		return true
	}
	wait := s.tokens.take(q.Token.ID, which)
	if wait <= 0 {
		return true
	}
	secs := int(wait.Seconds()) + 1
	what := map[tokenLimit]string{
		limitRequests:  "120 requests a minute",
		limitHeavy:     "60 previews and tests an hour",
		limitProposals: "20 proposals an hour",
		limitMarks:     "20 mark actions an hour",
		limitAnalyses:  "6 analyses an hour",
	}[which]
	w.Header().Set("Retry-After", fmt.Sprint(secs))
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": fmt.Sprintf("the token's limit of %s is reached; try again in %s", what, waitText(secs))})
	return false
}

// waitText says a wait of secs seconds in words: seconds up to two
// minutes, then whole minutes, rounded up.
func waitText(secs int) string {
	if secs < 120 {
		return fmt.Sprintf("%d %s", secs, plural(secs, "second", "seconds"))
	}
	m := (secs + 59) / 60
	return fmt.Sprintf("%d %s", m, plural(m, "minute", "minutes"))
}

// ---- The API ----

// apiToken answers who the token of the request is (GET /api/token), for
// ids-mcp.
func (s *Server) apiToken(w http.ResponseWriter, r *http.Request) {
	q := s.who(r)
	if q.Token == nil {
		badRequest(w, errors.New("this tells a program who its access token is; a login has none"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": q.Token.ID, "name": q.Token.Name, "owner": q.User, "role": q.Role, "expires": q.Token.Expires,
		"addresses": q.Token.Addresses, "version": buildversion.Version,
	})
}

// apiTokens lists the user's tokens and, for an admin, every token.
func (s *Server) apiTokens(w http.ResponseWriter, r *http.Request) {
	q := s.who(r)
	all := s.tokens.all()
	mine := []tokenInfo{}
	for _, ti := range all {
		if ti.Owner == q.User {
			mine = append(mine, ti)
		}
	}
	answer := map[string]any{"tokens": mine, "days": tokenDays, "admin_days": adminTokenDays, "default_days": 30, "roles": tokenRolesFor(q.Role)}
	if allows(q.Role, RoleAdmin) {
		answer["all"] = all
	}
	writeJSON(w, http.StatusOK, answer)
}

// tokenRolesFor lists the roles a user of role may give a token.
func tokenRolesFor(role string) []string {
	out := []string{}
	for _, r := range tokenRoles {
		if allows(role, r) {
			out = append(out, r)
		}
	}
	return out
}

// tokenRequest is what the Account and Users pages post.
type tokenRequest struct {
	Action    string `json:"action"` // "make" or "revoke"
	Name      string `json:"name,omitempty"`
	Role      string `json:"role,omitempty"`
	Days      int    `json:"days,omitempty"`
	Addresses bool   `json:"addresses,omitempty"`
	ID        string `json:"id,omitempty"`
	// Password is the user's own, asked again to make a token.
	Password string `json:"password,omitempty"`
}

// apiTokensPost makes a token, after the user's password, or revokes one
// (MC10). A user makes and revokes their own; an admin revokes any.
func (s *Server) apiTokensPost(w http.ResponseWriter, r *http.Request) {
	q := s.who(r)
	var tr tokenRequest
	if err := readJSON(w, r, maxAdminBody, &tr); err != nil {
		badRequest(w, err)
		return
	}
	switch tr.Action {
	case "make":
		if !s.confirm(w, r, q.User, tr.Password) {
			return
		}
		secret, st, err := s.tokens.make(q.User, q.Role, strings.TrimSpace(tr.Name), tr.Role, tr.Days, tr.Addresses)
		if err != nil {
			badRequest(w, err)
			return
		}
		shown := "addresses hidden"
		if st.Addresses {
			shown = "addresses shown"
		}
		s.logChange(change{User: q.User, Action: actionTokenCreated, Target: q.User, Role: st.Role,
			What: []string{fmt.Sprintf("Access token %q: %s, %d days, %s", st.Name, st.Role, tr.Days, shown)}})
		writeJSON(w, http.StatusOK, map[string]any{"token": secret, "info": tokenInfo{ID: st.ID, Name: st.Name, Owner: st.Owner,
			Role: st.Role, Created: st.Created, Expires: st.Expires, Addresses: st.Addresses}})
	case "revoke":
		st, err := s.tokens.revoke(tr.ID, q.User, allows(q.Role, RoleAdmin))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		s.logChange(change{User: q.User, Action: actionTokenRevoked, Target: st.Owner, Role: st.Role,
			What: []string{fmt.Sprintf("Access token %q of %s revoked", st.Name, st.Owner)}})
		writeJSON(w, http.StatusOK, map[string]string{"revoked": st.ID})
	default:
		badRequest(w, fmt.Errorf("action %q: give make or revoke", tr.Action))
	}
}

// ---- Proposals made with a token ----

// broadChange reports whether a change reaches a whole application (MC4):
// a rule off, a setting, or an exception without paths. A rule skip names
// its places, and a rule on adds detection.
func broadChange(object string, ch pendingChange) bool {
	switch ch.Kind {
	case kindRuleOff, kindSetting, kindSettingRemove, kindMode, kindLevel, kindHosts, kindPaths, kindRemoveApp, kindProfile,
		kindDefaultLevel, kindExclude, kindRuleSet, kindFiles, kindBodyLimit, kindRequireProfile, kindOwnRuleRemove,
		kindMLMode, kindMLThreshold, kindMLModel, kindMLTry, kindMLDefaultMode:
		// They reach every request of the application, or of every
		// application (part 2, MA1).
		return true
	case kindException:
		return ch.Exception == nil || len(ch.Exception.Paths) == 0
	case kindMLException:
		return ch.MLException == nil || len(ch.MLException.Paths) == 0
	}
	return false
}

var validFrom = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// tokenMayPropose checks a proposal made with an access token before it is
// added: what the token's role may propose (tokenMay), broad only when the
// request says so, a record it came from that is a record's id, at most
// maxTokenPending waiting, and the token's limit of proposals. Otherwise
// it answers and returns false.
func (s *Server) tokenMayPropose(w http.ResponseWriter, q requester, cr changeRequest, ch pendingChange) bool {
	status, msg, err := s.tokenProposalCheck(q, cr.Object, cr.Broad, ch)
	if err != nil {
		s.controlError(w, err)
		return false
	}
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return false
	}
	return s.tokenLimit(w, q, limitProposals)
}

// tokenProposalCheck says why a proposal made with an access token may not
// be added, with the answer's status, or 0 when it may; the limit of
// proposals is apart. The changes API and a mix's proposals (MA5) use it.
func (s *Server) tokenProposalCheck(q requester, object string, broad bool, ch pendingChange) (int, string, error) {
	if msg := tokenMay(q.Role, object, ch); msg != "" {
		return http.StatusForbidden, msg, nil
	}
	switch {
	case ch.Broad && !broad:
		return http.StatusUnprocessableEntity, "this change reaches the whole of " + reach(object) +
			": a rule off, a setting, or an exception without paths. Prefer an exception with paths; to propose this one anyway, give broad: true, and the Proposals page marks it broad", nil
	case ch.From != "" && !validFrom.MatchString(ch.From):
		return http.StatusBadRequest, "from names the record the change came from: its id, as the alerts give it", nil
	}
	all, err := s.control.allPending()
	if err != nil {
		return 0, "", err
	}
	waiting := 0
	for _, list := range all {
		for _, x := range list {
			if x.TokenID == q.Token.ID {
				waiting++
			}
		}
	}
	if waiting >= maxTokenPending {
		return http.StatusTooManyRequests, fmt.Sprintf("%d proposals made with this token wait already; an admin applies or turns them down first, or take some back", maxTokenPending), nil
	}
	return 0, "", nil
}

// tokenUndoRefusal says why an access token may not propose undoing v,
// or "" when it may. An undo puts back v's files as they were before it,
// which takes back v and every later version of those files, and gives
// back what an undo among them took back. A token never proposes a change
// of where alerts are sent or of what the records and the live input keep
// (MA3 of docs/mcp/development-plan-mcp-2.md), an undo's either.
func (s *Server) tokenUndoRefusal(v version) (string, error) {
	seen := map[string]bool{}
	var look func(v version) (string, error)
	look = func(v version) (string, error) {
		if seen[v.ID] {
			return "", nil
		}
		seen[v.ID] = true
		later, err := s.control.laterChanges(v)
		if err != nil {
			return "", err
		}
		for _, o := range append([]version{v}, later...) {
			for _, ch := range o.Items {
				if slices.Contains(tokenNeverKinds, ch.Kind) {
					what := ch.What
					if what == "" {
						what = ch.Kind
					}
					return fmt.Sprintf("undoing version %s would also change %q, of version %s: where alerts are sent and what the records and the live input keep are a person's settings, so a person undoes it on the dashboard", v.ID, what, o.ID), nil
				}
				if ch.Kind == kindRestore {
					u, err := s.control.readVersion(ch.Version)
					if err != nil {
						return "", err
					}
					if msg, err := look(u); msg != "" || err != nil {
						return msg, err
					}
				}
			}
		}
		return "", nil
	}
	return look(v)
}

// tokenMay says why a token of role may not propose ch for object, or ""
// when it may (MA1, MA3, MA7 of docs/mcp/development-plan-mcp-2.md). An
// analyst's token proposes what an analyst may, which the change path
// checks for every analyst; an admin's token every kind but those of
// tokenNeverKinds; every token gives an own rule with the form, never as
// text, whose actions could switch detection off.
func tokenMay(role, object string, ch pendingChange) string {
	switch {
	case slices.Contains(tokenNeverKinds, ch.Kind):
		return "where alerts are sent and what the records and the live input keep are a person's settings, changed on the dashboard's Settings page; an access token doesn't propose them"
	case slices.Contains(ownKinds, ch.Kind) && ch.Kind != kindOwnRuleRemove && (ch.Own == nil || ch.Text != ""):
		return "an access token gives an own rule with the form (own), never as text"
	case object == objectGlobal && !allows(role, RoleAdmin) && !slices.Contains(ownKinds, ch.Kind):
		return "an analyst's access token proposes changes for one application, or an own rule with the form; the other settings for every application need an admin's token"
	}
	return ""
}
