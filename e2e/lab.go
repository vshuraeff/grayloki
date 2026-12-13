//go:build e2e

// Package e2e holds black-box tests against the lab stand; see lab/README.md.
package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// datasource uids provisioned in lab/grafana/provisioning/datasources.
const (
	dsGrayloki = "grayloki"
	dsSniffed  = "loki-sniffed"
)

// Config holds the stand addresses; the defaults fit the test runner container on the lab network.
type Config struct {
	GraylogURL string
	GrafanaURL string
	LokiURL    string
	// SeedAnchor is the path of lab/.seed-anchor, relative to the e2e package directory.
	SeedAnchor string
}

// ConfigFromEnv reads E2E_GRAYLOG_URL, E2E_GRAFANA_URL, E2E_LOKI_URL and E2E_SEED_ANCHOR.
func ConfigFromEnv(getenv func(string) string) Config {
	pick := func(key, def string) string {
		if v := getenv(key); v != "" {
			return strings.TrimRight(v, "/")
		}
		return def
	}
	return Config{
		GraylogURL: pick("E2E_GRAYLOG_URL", "http://172.31.77.10:9000"),
		GrafanaURL: pick("E2E_GRAFANA_URL", "http://grafana:3000"),
		LokiURL:    pick("E2E_LOKI_URL", "http://loki:3100"),
		SeedAnchor: pick("E2E_SEED_ANCHOR", "../lab/.seed-anchor"),
	}
}

// User is a lab user: seed.sh creates it in Graylog, and Grafana creates it from the ldap directory on its first
// login, with the same login and password in both.
type User struct {
	Login    string
	Password string
}

func labUser(login string) User { return User{Login: login, Password: login + "-Passw0rd!"} }

// Window is an absolute time range.
type Window struct {
	From time.Time
	To   time.Time
}

// align widens the window to multiples of step so range queries start and end on step boundaries.
func (w Window) align(step time.Duration) Window {
	return Window{From: w.From.Truncate(step), To: w.To.Add(step - 1).Truncate(step)}
}

// Lab talks to the stand through an injected client.
type Lab struct {
	cfg Config
	hc  *http.Client
}

func newLab(cfg Config, hc *http.Client) *Lab {
	return &Lab{cfg: cfg, hc: hc}
}

const maxBody = 32 << 20

// do sends one request and returns the status and body; a transport error is the only error.
func (l *Lab) do(ctx context.Context, method, url string, hdr http.Header, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("encode request body: %v", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return 0, nil, fmt.Errorf("build request: %v", err)
	}
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := l.hc.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: read body: %v", method, url, err)
	}
	return resp.StatusCode, b, nil
}

// doOK is do plus a 2xx check whose error carries an excerpt of the body.
func (l *Lab) doOK(ctx context.Context, method, url string, hdr http.Header, body any) ([]byte, error) {
	status, b, err := l.do(ctx, method, url, hdr, body)
	if err != nil {
		return nil, err
	}
	if status < 200 || status > 299 {
		return nil, fmt.Errorf("%s %s: status %d: %s", method, url, status, excerpt(b))
	}
	return b, nil
}

func basicAuth(user, pass string) http.Header {
	h := http.Header{}
	h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
	return h
}

func excerpt(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}
