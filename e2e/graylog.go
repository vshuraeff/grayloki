//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"
)

const graylogTime = "2006-01-02T15:04:05.000Z"

// GraylogSession is a per-user Graylog session obtained through the trusted header, the way grayloki gets one.
type GraylogSession struct {
	lab   *Lab
	Login string
	auth  http.Header
}

// GraylogLogin opens a session for login; Graylog only honours the trusted header from the runner's address.
// The session response may hold a credential, so no error carries any of its body.
func (l *Lab) GraylogLogin(ctx context.Context, login string) (*GraylogSession, error) {
	hdr := http.Header{}
	hdr.Set("Remote-User", login)
	hdr.Set("X-Requested-By", "grayloki-e2e")
	status, b, err := l.do(ctx, "GET", l.cfg.GraylogURL+"/api/system/sessions", hdr, nil)
	if err != nil {
		return nil, fmt.Errorf("graylog session for %s: %v", login, err)
	}
	if status < 200 || status > 299 {
		return nil, fmt.Errorf("graylog session for %s: status %d", login, status)
	}
	var s struct {
		SessionID string `json:"session_id"`
		IsValid   bool   `json:"is_valid"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("graylog session for %s: response not decodable (%T)", login, err)
	}
	if !s.IsValid || s.SessionID == "" {
		return nil, fmt.Errorf("graylog session for %s: response is not a valid session (is this run on the trusted runner address 172.31.77.31?)", login)
	}
	return l.graylogAuth(login, basicAuth(s.SessionID, "session")), nil
}

// GraylogAdmin is the lab admin, who reads every stream; tests use it to check the fixtures exist.
func (l *Lab) GraylogAdmin() *GraylogSession {
	return l.graylogAuth("admin", basicAuth("admin", "admin"))
}

func (l *Lab) graylogAuth(login string, auth http.Header) *GraylogSession {
	auth.Set("X-Requested-By", "grayloki-e2e")
	return &GraylogSession{lab: l, Login: login, auth: auth}
}

// Messages returns every message the user can read in the window, as Graylog answers that user.
func (s *GraylogSession) Messages(ctx context.Context, w Window) ([]LogEntry, error) {
	req := map[string]any{
		"query": "*",
		"timerange": map[string]string{
			"type": "absolute",
			"from": w.From.UTC().Format(graylogTime),
			"to":   w.To.UTC().Format(graylogTime),
		},
		"sort":       "timestamp",
		"sort_order": "asc",
		"from":       0,
		"size":       pageLimit,
		"fields":     []string{"message", "timestamp", "seed_id", "streams"},
	}
	b, err := s.lab.doOK(ctx, "POST", s.lab.cfg.GraylogURL+"/api/search/messages", s.auth, req)
	if err != nil {
		return nil, fmt.Errorf("graylog search as %s: %v", s.Login, err)
	}
	var resp struct {
		Schema []struct {
			Field string `json:"field"`
		} `json:"schema"`
		Rows [][]json.RawMessage `json:"datarows"`
	}
	if err := json.Unmarshal(b, &resp); err != nil {
		return nil, fmt.Errorf("graylog search as %s: decode: %v: %s", s.Login, err, excerpt(b))
	}
	col := map[string]int{}
	for i, c := range resp.Schema {
		col[c.Field] = i
	}
	msgIdx, okMsg := col["message"]
	tsIdx, okTS := col["timestamp"]
	idIdx, okID := col["seed_id"]
	stIdx, okSt := col["streams"]
	if !okMsg || !okTS {
		return nil, fmt.Errorf("graylog search as %s: schema lacks message or timestamp: %s", s.Login, excerpt(b))
	}
	out := make([]LogEntry, 0, len(resp.Rows))
	for _, row := range resp.Rows {
		if len(row) != len(resp.Schema) {
			return nil, fmt.Errorf("graylog search as %s: row of %d columns for %d schema columns", s.Login, len(row), len(resp.Schema))
		}
		var e LogEntry
		var ts string
		if err := json.Unmarshal(row[msgIdx], &e.Line); err != nil {
			return nil, fmt.Errorf("graylog search as %s: message: %v", s.Login, err)
		}
		if err := json.Unmarshal(row[tsIdx], &ts); err != nil {
			return nil, fmt.Errorf("graylog search as %s: timestamp: %v", s.Login, err)
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return nil, fmt.Errorf("graylog search as %s: timestamp %q: %v", s.Login, ts, err)
		}
		e.TS = t.UnixMilli()
		if okID {
			if err := json.Unmarshal(row[idIdx], &e.ID); err != nil {
				return nil, fmt.Errorf("graylog search as %s: seed_id: %v", s.Login, err)
			}
		}
		if okSt {
			var titles []string
			if err := json.Unmarshal(row[stIdx], &titles); err != nil {
				return nil, fmt.Errorf("graylog search as %s: streams: %v", s.Login, err)
			}
			// titles of streams the user cannot read come back empty
			for _, title := range titles {
				if title != "" {
					e.Streams = append(e.Streams, title)
				}
			}
			sort.Strings(e.Streams)
		}
		out = append(out, e)
	}
	if len(out) >= pageLimit {
		return nil, fmt.Errorf("graylog returned a full page of %d messages as %s; narrow the window", pageLimit, s.Login)
	}
	return out, nil
}
