package record

import (
	"strings"
	"time"

	"github.com/EfeSipahi/ids-system/internal/analysis"
	"github.com/EfeSipahi/ids-system/internal/engine"
	"github.com/EfeSipahi/ids-system/internal/httpmodel"
	"github.com/EfeSipahi/ids-system/internal/profile"
	"github.com/EfeSipahi/ids-system/internal/result"
)

// Wanted reports whether a request gets a record: when a rule matched, when
// the profile found something, when the request could not be inspected
// completely, or when its response's body could not be read (R1, F9, M05,
// B8). Other requests are only counted. prof is nil when the configuration
// has no applications.
func Wanted(req *httpmodel.Request, res *engine.Result, prof *profile.Result) bool {
	return len(res.Matches) > 0 || !req.Complete() || prof != nil && len(prof.Findings) > 0
}

// WantedOutcome is Wanted with the ML layer: a request also gets a record
// when the ML layer found something (ML4), whatever its mode, and when it
// read the request only partly (ML7).
func WantedOutcome(o analysis.Outcome) bool {
	return Wanted(o.Rules.Request, o.Rules, o.Profile) || o.ML.Found() || mlPartly(o.ML)
}

// builder turns the engine's result for one request into a record.
type builder struct {
	masker
	full   bool
	engine Engine
}

// build makes the record of req. res must be the result of evaluating req,
// and prof, when the configuration has applications, the result of checking
// it against its application's profile. live is set for a request of a live
// input.
func (b builder) build(req *httpmodel.Request, o analysis.Outcome, live *Live, id, run string, now time.Time) Request {
	res, prof := o.Rules, o.Profile
	var secretPath []int
	var pathValues []string
	if prof != nil {
		secretPath, pathValues = prof.SecretPath, prof.SecretValues
	}
	s := b.collect(req, pathValues...)
	rec := Request{
		Type:      TypeRequest,
		Schema:    Schema,
		ID:        id,
		Run:       run,
		Time:      now.UTC(),
		DecidedBy: DecidedBy,
		Client:    Client{IP: req.Received.RemoteAddr, Port: req.Received.RemotePort},
		Server: Server{
			Host: s.text(first(req.HeaderValues("Host")), maxHost),
			IP:   req.Received.LocalAddr,
			Port: req.Received.LocalPort,
		},
		HTTP:     b.http(req, s, secretPath),
		Analysis: result.NewAnalysis(req),
		Findings: []Finding{},
		Score:    result.NewScore(res),
		Outbound: result.NewOutboundScore(res),
		Engine:   b.engine,
	}
	rec.Alert = rec.Score.Exceeded || rec.Outbound != nil && rec.Outbound.Exceeded
	profileAlerts := false
	if prof != nil {
		app := result.NewApplication(prof.App, b.engine.ParanoiaLevel)
		rec.Application = &app
		rec.Profile = newProfile(*prof, s)
		rec.AlertBy = result.AlertBy(rec.Score, rec.Outbound, *prof)
		rec.Alert = len(rec.AlertBy) > 0
		if prof.App != nil && prof.App.Profile.Mode == profile.ModeAlert {
			rec.DecidedBy = DecidedByProfile
			profileAlerts = true
		}
	}
	if b.engine.ml != nil {
		rec.FoundBy = result.FoundBy(rec.Score, rec.Outbound, prof, o.ML)
	}
	if o.ML != nil {
		rec.ML = b.mlSection(req, o.ML, s)
		mlIssue(&rec.Analysis, o.ML)
		rec.AlertBy = result.AlertByWithML(rec.Score, rec.Outbound, prof, o.ML)
		rec.Alert = len(rec.AlertBy) > 0
		if o.ML.Mode == profile.MLAlert {
			rec.DecidedBy = DecidedByML
			if profileAlerts {
				rec.DecidedBy = DecidedByProfileML
			}
		}
	}
	for _, m := range res.Matches {
		rec.Findings = append(rec.Findings, b.finding(m, s))
	}
	if b.full && rec.Alert {
		rec.Full = b.fullRequest(req, s)
	}
	if live != nil {
		b.addLive(&rec, live, s)
	}
	b.addResponse(&rec, req, s)
	return rec
}

// addResponse describes the response the rules read: for a live input,
// added to what the copy said of it; for a request file's response, from
// its own headers. The body itself is never recorded (B9).
func (b builder) addResponse(rec *Request, req *httpmodel.Request, s secrets) {
	r := req.Response
	if r == nil {
		return
	}
	if rec.Response == nil {
		rec.Response = &Response{
			Status:      r.Received.Status,
			ContentType: s.text(lastHeader(r.Received.Headers, "Content-Type"), maxContentType),
			Encoding:    s.text(lastHeader(r.Received.Headers, "Content-Encoding"), maxContentType),
			BodyLength:  max(r.Received.BodyLength, int64(len(r.Received.Body))),
			BodyCopied:  len(r.Received.Body),
		}
	}
	rec.Response.Analysis = r.Status.Body.String()
	rec.Response.Reason = s.text(r.Status.Reason, maxMessage)
	rec.Response.Unreadable = r.Status.Unreadable
	rec.Response.Decoded = r.Decoded
}

// lastHeader returns the value of the last header called name, or "".
func lastHeader(headers []httpmodel.Header, name string) string {
	value := ""
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			value = h.Value
		}
	}
	return value
}

// addLive adds what a live input knows of the request. Its texts pass
// through the secrets like any other: the server name and the response's
// types come from the client or the application.
func (b builder) addLive(rec *Request, live *Live, s secrets) {
	rec.Proxy = &Proxy{RequestID: s.text(live.Proxy.RequestID, maxShortText), Received: live.Proxy.Received.UTC()}
	if live.Connection != (Client{}) {
		c := live.Connection
		rec.Connection = &c
	}
	if t := live.TLS; t != nil {
		rec.TLS = &TLS{
			Version:    s.text(t.Version, maxShortText),
			Cipher:     s.text(t.Cipher, maxShortText),
			ServerName: s.text(t.ServerName, maxHost),
			ALPN:       s.text(t.ALPN, maxShortText),
		}
	}
	if r := live.Response; r != nil {
		rec.Response = &Response{
			Status:      r.Status,
			ContentType: s.text(r.ContentType, maxContentType),
			Encoding:    s.text(r.Encoding, maxContentType),
			BodyLength:  r.BodyLength,
			BodyCopied:  r.BodyCopied,
			Note:        s.text(r.Note, maxShortText),
		}
	}
}

func (b builder) http(req *httpmodel.Request, s secrets, secretPath []int) HTTP {
	h := HTTP{
		Method:      s.text(req.Received.Method, maxHeaderName),
		Path:        s.text(maskPath(req.Parsed.Path, secretPath), maxPath),
		Query:       s.text(b.maskQuery(req.Parsed.RawQuery), maxQuery),
		Version:     s.text(req.Received.Version, maxHeaderName),
		UserAgent:   s.text(first(req.HeaderValues("User-Agent")), maxUserAgent),
		Referer:     s.text(b.maskURL(first(req.HeaderValues("Referer"))), maxReferer),
		ContentType: s.text(first(req.HeaderValues("Content-Type")), maxContentType),
		BodyLength:  int(req.BodyLength()),
		HeaderNames: []string{},
	}
	for i, header := range req.Received.Headers {
		if i == maxHeaders {
			h.HeaderNames = append(h.HeaderNames, "…")
			break
		}
		h.HeaderNames = append(h.HeaderNames, s.text(header.Name, maxHeaderName))
	}
	for i, c := range req.Parsed.Cookies {
		if i == maxCookies {
			break
		}
		h.Cookies = append(h.Cookies, Cookie{Name: s.text(c.Name, maxHeaderName), Hash: b.cookieHash(c.Value)})
	}
	return h
}

func (b builder) finding(m engine.Match, s secrets) Finding {
	text := s.text
	if wholeLocation(m.VarName) {
		text = s.wholeText
	}
	f := Finding{
		RuleID:   m.RuleID,
		Severity: m.Severity,
		Message:  text(m.Message, maxMessage),
		Location: s.text(m.VarName, maxHeaderName),
		Side:     result.Side(m),
		Matched:  text(result.MatchedText(m), maxMatched),
		Data:     text(m.Data, maxMatched),
		Action:   m.Action,
		Tags:     m.Tags,
		TryOut:   m.TryOut,
	}
	if b.secretLocation(m.VarName) {
		// The matched value is the secret itself; the rule and the place
		// are enough to know what happened.
		if f.Matched != "" {
			f.Matched = Masked
		}
		if m.Data != "" {
			f.Data = Masked
		}
		if m.MessageSensitive {
			f.Message = result.Hidden
		}
	}
	return f
}

func (b builder) fullRequest(req *httpmodel.Request, s secrets) *Full {
	full := &Full{Headers: [][2]string{}}
	for _, h := range req.Received.Headers {
		value := Masked
		if !b.secretHeader(h.Name) {
			value = s.text(h.Value, maxHeaderValue)
		}
		full.Headers = append(full.Headers, [2]string{s.text(h.Name, maxHeaderName), value})
	}
	full.Body = s.wholeText(b.maskBody(req), maxBody)
	return full
}

// maskBody returns the body with the values of secret form and JSON fields
// masked. Secret values in other body formats are removed by the secrets
// pass, which knows them from the parsed fields.
func (b builder) maskBody(req *httpmodel.Request) string {
	body := string(req.Received.Body)
	switch req.Status.BodyFormat {
	case "form":
		return b.maskQuery(body)
	case "json":
		return b.maskJSON(req.Received.Body)
	}
	return body
}

// newProfile returns the profile part of a record, or nil for a request
// of no application without a finding.
func newProfile(res profile.Result, s secrets) *Profile {
	if res.App == nil && len(res.Findings) == 0 {
		return nil
	}
	p := &Profile{Findings: []profile.Finding{}, BodyChecked: res.BodyChecked}
	for i, f := range res.Findings {
		if i == maxProfileFindings {
			p.Omitted = len(res.Findings) - i
			break
		}
		p.Findings = append(p.Findings, profile.Finding{
			Kind:     f.Kind,
			Location: s.text(f.Location, maxHeaderName),
			Message:  s.text(f.Message, maxMessage),
		})
	}
	return p
}

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return strings.TrimSpace(values[0])
}
