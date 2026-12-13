//go:build e2e

package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"grayloki/internal/identity"
)

const identityDenialBody = "unauthorized\n"

func TestFacadeRejectsAnonymous(t *testing.T) {
	lab := newTestLab()
	lab.hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	base := os.Getenv("E2E_GRAYLOKI_URL")
	if base == "" {
		base = "http://grayloki:3100"
	}
	api := strings.TrimRight(base, "/") + "/loki/api/v1/"
	query := url.Values{"query": {appLogs}}.Encode()
	for _, route := range []string{"query_range", "labels", "drilldown-limits"} {
		t.Run(route, func(t *testing.T) {
			status, body, err := lab.do(t.Context(), http.MethodGet, api+route+"?"+query, nil, nil)
			if err != nil {
				t.Fatalf("anonymous facade request: %v", err)
			}
			if status != http.StatusUnauthorized || string(body) != identityDenialBody {
				t.Fatalf("anonymous facade request: status = %d, want 401 with the fixed denial body", status)
			}
		})
	}
	t.Run("tail upgrade", func(t *testing.T) {
		conn, resp, err := websocket.Dial(t.Context(), api+"tail?"+query, &websocket.DialOptions{HTTPClient: lab.hc})
		if err == nil {
			conn.CloseNow()
			t.Fatal("anonymous tail upgraded")
		}
		if resp == nil {
			t.Fatalf("anonymous tail received no HTTP response: %v", err)
		}
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			t.Fatalf("read tail rejection: %v", readErr)
		}
		if resp.StatusCode != http.StatusUnauthorized || string(body) != identityDenialBody {
			t.Fatalf("anonymous tail upgrade: status = %d, want 401 with the fixed denial body", resp.StatusCode)
		}
	})
}

func TestFacadeRejectsDeniedGrafanaAdmin(t *testing.T) {
	lab := newTestLab()
	auth := basicAuth("admin", "admin")
	status, body, err := lab.do(t.Context(), http.MethodGet, lab.cfg.GrafanaURL+"/api/user", auth, nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("local Grafana fixture login: status = %d, error = %v", status, err)
	}
	if user := acceptanceDecode[struct{ Login string }](t, body); user.Login != "admin" {
		t.Fatal("Grafana returned the wrong local fixture identity")
	}
	now := time.Now()
	params := acceptanceRange(Window{From: now.Add(-time.Minute), To: now}, allLogs)
	resource := lab.cfg.GrafanaURL + "/api/datasources/uid/" + dsGrayloki + "/resources/labels?" + params.Encode()
	status, _, err = lab.do(t.Context(), http.MethodGet, resource, auth, nil)
	if err != nil || status != http.StatusUnauthorized {
		t.Fatalf("labels with local Grafana login: status = %d, want 401, error = %v", status, err)
	}
}

// the header and token cases run only against local middleware with generated keys.
func TestAcceptanceIdentityFixtureRejections(t *testing.T) {
	const header = "X-Test-Workload"
	const issuer = "https://identity.test/"
	const login = "alice-fixture"
	secret := rand.Text()
	now := time.Unix(1800000000, 0)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"keys":[{"kid":"fixture","kty":"EC","crv":"P-256","x":%q,"y":%q}]}`,
			encode(key.X.FillBytes(make([]byte, 32))), encode(key.Y.FillBytes(make([]byte, 32))))
	}))
	t.Cleanup(jwks.Close)
	verifier, err := identity.New(identity.Config{
		WorkloadHeader: header, WorkloadSecret: []byte(secret), JWKSURL: jwks.URL,
		Issuer: issuer, Audience: "org:1", AllowedAuth: []string{"ldap"},
		Now: func() time.Time { return now }, Client: jwks.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	token := func(expiry time.Time, authMethod string) string {
		t.Helper()
		payload, err := json.Marshal(map[string]any{
			"iss": issuer, "aud": "org:1", "exp": expiry.Unix(),
			"type": "user", "sub": "user:fixture", "username": login, "authenticatedBy": authMethod,
		})
		if err != nil {
			t.Fatal(err)
		}
		signed := encode([]byte(`{"alg":"ES256","kid":"fixture"}`)) + "." + encode(payload)
		hash := sha256.Sum256([]byte(signed))
		r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		signature := make([]byte, 64)
		r.FillBytes(signature[:32])
		s.FillBytes(signature[32:])
		return signed + "." + encode(signature)
	}
	valid := token(now.Add(time.Minute), "ldap")
	for _, tc := range []struct {
		name     string
		workload bool
		token    string
		extra    http.Header
		want     int
	}{
		{name: "valid fixture", workload: true, token: valid, want: http.StatusNoContent},
		{name: "conflicting unsigned username", workload: true, token: valid, extra: http.Header{"X-Grafana-User": {"bob-fixture"}}, want: http.StatusNoContent},
		{name: "missing workload", token: valid, want: http.StatusUnauthorized},
		{name: "claimed username without identity", workload: true, extra: http.Header{"X-Grafana-User": {login}}, want: http.StatusUnauthorized},
		{name: "malformed identity", workload: true, token: "invalid-fixture", want: http.StatusUnauthorized},
		{name: "expired identity", workload: true, token: token(now.Add(-time.Minute), "ldap"), want: http.StatusUnauthorized},
		{name: "alert without identity", workload: true, extra: http.Header{"FromAlert": {"true"}}, want: http.StatusUnauthorized},
		{name: "auth method outside allowlist", workload: true, token: token(now.Add(time.Minute), "password"), want: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/loki/api/v1/labels", nil)
			for name, values := range tc.extra {
				for _, value := range values {
					req.Header.Add(name, value)
				}
			}
			if tc.workload {
				req.Header.Set(header, secret)
			}
			if tc.token != "" {
				req.Header.Set(identity.IDHeader, tc.token)
			}
			reached := false
			handler := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				p, ok := identity.FromContext(r.Context())
				if !ok || p.Login != login {
					t.Error("downstream handler received the wrong principal")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.want || reached != (tc.want == http.StatusNoContent) {
				t.Fatalf("status = %d, reached downstream = %t, want status %d", rec.Code, reached, tc.want)
			}
			if tc.want == http.StatusUnauthorized {
				media, _, err := mime.ParseMediaType(rec.Header().Get("Content-Type"))
				if err != nil || media != "text/plain" || rec.Body.String() != identityDenialBody {
					t.Fatal("rejection lacks the fixed plain-text response")
				}
			}
		})
	}
}
