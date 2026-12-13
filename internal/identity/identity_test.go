package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testHeader = "X-Grayloki-Workload"
	testKid    = "id-2026-12-es256"
)

var testStart = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// testEnv is a grafana stand-in: a JWKS server with rotatable keys and a token signer.
type testEnv struct {
	t      *testing.T
	secret string
	clock  *fakeClock
	srv    *httptest.Server
	hits   atomic.Int64
	v      *Verifier

	mu        sync.Mutex
	status    int
	body      []byte
	keys      map[string]*ecdsa.PrivateKey
	withdrawn map[string]bool // still signs tokens, no longer published
}

func newEnv(t *testing.T, mutate func(*Config)) *testEnv {
	t.Helper()
	e := &testEnv{t: t, secret: rand.Text(), clock: &fakeClock{t: testStart}, status: http.StatusOK, keys: map[string]*ecdsa.PrivateKey{}, withdrawn: map[string]bool{}}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.hits.Add(1)
		e.mu.Lock()
		status, body := e.status, e.body
		e.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write(body)
	}))
	t.Cleanup(e.srv.Close)
	cfg := Config{
		WorkloadHeader: testHeader,
		WorkloadSecret: []byte(e.secret),
		JWKSURL:        e.srv.URL + "/api/signing-keys/keys",
		Issuer:         "http://localhost:3000/",
		Audience:       "org:1",
		AllowedAuth:    []string{"ldap", "oauth_generic_oauth"},
		DenyUsers:      []string{"admin"},
		Now:            e.clock.now,
		Client:         e.srv.Client(),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	v, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.v = v
	e.addKey(testKid)
	return e
}

// addKey generates a key under kid and publishes it with the keys already held.
func (e *testEnv) addKey(kid string) *ecdsa.PrivateKey {
	e.t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	e.keys[kid] = priv
	e.mu.Unlock()
	e.publish(nil)
	return priv
}

// publish serves the given raw JWKS body, or every held key when raw is nil.
func (e *testEnv) publish(raw []byte) {
	e.t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if raw != nil {
		e.body = raw
		return
	}
	var list []map[string]string
	for kid, priv := range e.keys {
		if e.withdrawn[kid] {
			continue
		}
		list = append(list, jwkOf(e.t, kid, &priv.PublicKey))
	}
	b, err := json.Marshal(map[string]any{"keys": list})
	if err != nil {
		e.t.Fatal(err)
	}
	e.body = b
}

// dropKey withdraws kid from the JWKS while tests can still sign with it.
func (e *testEnv) dropKey(kid string) {
	e.mu.Lock()
	e.withdrawn[kid] = true
	e.mu.Unlock()
	e.publish(nil)
}

func (e *testEnv) setStatus(code int) {
	e.mu.Lock()
	e.status = code
	e.mu.Unlock()
}

func (e *testEnv) key(kid string) *ecdsa.PrivateKey {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.keys[kid]
}

func jwkOf(t *testing.T, kid string, pub *ecdsa.PublicKey) map[string]string {
	t.Helper()
	b, err := pub.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"use": "sig", "kty": "EC", "kid": kid, "crv": "P-256", "alg": "ES256",
		"x": b64.EncodeToString(b[1:33]), "y": b64.EncodeToString(b[33:]),
	}
}

// realClaims models a grafana 13 generic oauth user, timed at now.
func realClaims(now time.Time) map[string]any {
	return map[string]any{
		"aud": "org:1", "authenticatedBy": "oauth_generic_oauth", "email": "alice@lab.local",
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"identifier": "cg6ugpbusalmoe", "iss": "http://localhost:3000/", "name": "alice",
		"namespace": "default", "role": "Viewer", "sub": "user:2", "type": "user", "username": "alice",
	}
}

func realHeader(kid string) map[string]any {
	return map[string]any{"alg": "ES256", "kid": kid, "typ": "jwt"}
}

func seg(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b64.EncodeToString(b)
}

func rawSig(t *testing.T, priv *ecdsa.PrivateKey, input string) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

func sign(t *testing.T, priv *ecdsa.PrivateKey, header, claims any) string {
	t.Helper()
	input := seg(t, header) + "." + seg(t, claims)
	return input + "." + b64.EncodeToString(rawSig(t, priv, input))
}

func (e *testEnv) token(claims map[string]any) string {
	e.t.Helper()
	return sign(e.t, e.key(testKid), realHeader(testKid), claims)
}

func (e *testEnv) request(token string) *http.Request {
	r := httptest.NewRequestWithContext(e.t.Context(), http.MethodGet, "/loki/api/v1/labels", nil)
	r.Header.Set(testHeader, e.secret)
	if token != "" {
		r.Header.Set(IDHeader, token)
	}
	return r
}

func with(m map[string]any, k string, v any) map[string]any {
	out := maps.Clone(m)
	if v == nil {
		delete(out, k)
	} else {
		out[k] = v
	}
	return out
}

func TestRealTokenShape(t *testing.T) {
	e := newEnv(t, nil)
	pub := &e.key(testKid).PublicKey
	j := jwkOf(t, testKid, pub)
	// the exact JWKS document grafana serves at /api/signing-keys/keys
	e.publish([]byte(`{"keys":[{"use":"sig","kty":"EC","kid":"id-2026-12-es256","crv":"P-256","alg":"ES256","x":"` + j["x"] + `","y":"` + j["y"] + `"}]}`))
	r := e.request(e.token(realClaims(testStart)))
	r.Header.Set("X-Grafana-User", "bob")

	p, err := e.v.Authenticate(r)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	exp := time.Unix(testStart.Add(5*time.Minute).Unix(), 0)
	if !p.Expires.Equal(exp) {
		t.Fatalf("expires = %v, want %v", p.Expires, exp)
	}
	want := Principal{Subject: "user:2", Login: "alice", Email: "alice@lab.local", Org: "org:1", AuthenticatedBy: "oauth_generic_oauth", Expires: p.Expires}
	if p != want {
		t.Fatalf("principal = %+v, want %+v", p, want)
	}
	if got := e.hits.Load(); got != 1 {
		t.Fatalf("jwks hits = %d, want 1", got)
	}
	// cached keys: a second request does not refetch.
	if _, err := e.v.Authenticate(e.request(e.token(realClaims(testStart)))); err != nil {
		t.Fatalf("second Authenticate: %v", err)
	}
	if got := e.hits.Load(); got != 1 {
		t.Fatalf("jwks hits after cached request = %d, want 1", got)
	}
}

func TestRejections(t *testing.T) {
	e := newEnv(t, nil)
	priv := e.key(testKid)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := realClaims(testStart)
	goodTok := e.token(good)
	parts := strings.Split(goodTok, ".")
	pubBytes, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	hs256 := func() string {
		input := seg(t, map[string]any{"alg": "HS256", "kid": testKid, "typ": "jwt"}) + "." + seg(t, good)
		mac := hmac.New(sha256.New, pubBytes)
		mac.Write([]byte(input))
		return input + "." + b64.EncodeToString(mac.Sum(nil))
	}
	withSig := func(sig []byte) string { return parts[0] + "." + parts[1] + "." + b64.EncodeToString(sig) }
	derSig := func() string {
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		der, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return withSig(der)
	}
	padded := func() string {
		std := base64.URLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"id-2026-12-es256","typ":"jwt"}`))
		input := std + "." + parts[1]
		return input + "." + b64.EncodeToString(rawSig(t, priv, input))
	}

	cases := []struct {
		name  string
		req   func() *http.Request
		token string
		want  error
	}{
		{name: "no workload header", req: func() *http.Request { r := e.request(goodTok); r.Header.Del(testHeader); return r }, want: errWorkload},
		{name: "wrong workload secret", req: func() *http.Request {
			r := e.request(goodTok)
			r.Header.Set(testHeader, e.secret[:len(e.secret)-1]+"!")
			return r
		}, want: errWorkload},
		{name: "workload secret prefix", req: func() *http.Request { r := e.request(goodTok); r.Header.Set(testHeader, e.secret[:8]); return r }, want: errWorkload},
		{name: "repeated workload header", req: func() *http.Request { r := e.request(goodTok); r.Header.Add(testHeader, e.secret); return r }, want: errWorkload},
		{name: "no token", token: "", want: errNoToken},
		{name: "only x-grafana-user", req: func() *http.Request { r := e.request(""); r.Header.Set("X-Grafana-User", "alice"); return r }, want: errNoToken},
		{name: "repeated token", req: func() *http.Request { r := e.request(goodTok); r.Header.Add(IDHeader, goodTok); return r }, want: errNoToken},
		{name: "alg none", token: seg(t, map[string]any{"alg": "none", "kid": testKid}) + "." + parts[1] + ".", want: errAlg},
		{name: "alg HS256", token: hs256(), want: errAlg},
		{name: "alg RS256", token: sign(t, priv, map[string]any{"alg": "RS256", "kid": testKid}, good), want: errAlg},
		{name: "alg lowercase", token: sign(t, priv, map[string]any{"alg": "es256", "kid": testKid}, good), want: errAlg},
		{name: "no kid", token: sign(t, priv, map[string]any{"alg": "ES256"}, good), want: errMalformed},
		{name: "crit header", token: sign(t, priv, map[string]any{"alg": "ES256", "kid": testKid, "crit": []string{"exp"}}, good), want: errMalformed},
		{name: "unknown kid", token: sign(t, priv, realHeader("id-1999-01-es256"), good), want: errUnknownKey},
		{name: "two segments", token: parts[0] + "." + parts[1], want: errMalformed},
		{name: "extra segment", token: goodTok + "." + parts[2], want: errMalformed},
		{name: "empty token", token: "..", want: errMalformed},
		{name: "padded base64", token: padded(), want: errMalformed},
		{name: "std base64 alphabet", token: strings.Replace(goodTok, parts[1], strings.NewReplacer("-", "+", "_", "/").Replace(parts[1])+"+", 1), want: errMalformed},
		{name: "bad base64 header", token: "e" + goodTok, want: errMalformed},
		{name: "header not json", token: b64.EncodeToString([]byte("nope")) + "." + parts[1] + "." + parts[2], want: errMalformed},
		{name: "oversized token", token: goodTok + strings.Repeat("A", maxTokenBytes), want: errMalformed},
		{name: "signature 63 bytes", token: withSig(make([]byte, 63)), want: errSignature},
		{name: "signature 65 bytes", token: withSig(make([]byte, 65)), want: errSignature},
		{name: "signature DER", token: derSig(), want: errSignature},
		{name: "signature zero", token: withSig(make([]byte, 64)), want: errSignature},
		{name: "signed by other key", token: sign(t, other, realHeader(testKid), good), want: errSignature},
		{name: "tampered payload", token: parts[0] + "." + seg(t, with(good, "username", "bob")) + "." + parts[2], want: errSignature},
		{name: "payload not json", token: sign(t, priv, realHeader(testKid), "alice"), want: errMalformed},
		{name: "wrong issuer", token: e.token(with(good, "iss", "http://evil:3000/")), want: errIssuer},
		{name: "issuer without slash", token: e.token(with(good, "iss", "http://localhost:3000")), want: errIssuer},
		{name: "no issuer", token: e.token(with(good, "iss", nil)), want: errIssuer},
		{name: "wrong audience", token: e.token(with(good, "aud", "org:2")), want: errAudience},
		{name: "audience array without org", token: e.token(with(good, "aud", []string{"org:2", "org:3"})), want: errAudience},
		{name: "audience number", token: e.token(with(good, "aud", 1)), want: errMalformed},
		{name: "no audience", token: e.token(with(good, "aud", nil)), want: errAudience},
		{name: "expired beyond skew", token: e.token(with(good, "exp", testStart.Add(-31*time.Second).Unix())), want: errExpired},
		{name: "no exp", token: e.token(with(good, "exp", nil)), want: errExpired},
		{name: "exp beyond range", token: e.token(with(good, "exp", 1e300)), want: errExpired},
		{name: "exp string", token: e.token(with(good, "exp", "9999999999")), want: errMalformed},
		{name: "nbf in future", token: e.token(with(good, "nbf", testStart.Add(time.Minute).Unix())), want: errExpired},
		{name: "service type", token: e.token(with(good, "type", "service-account")), want: errType},
		{name: "no type", token: e.token(with(good, "type", nil)), want: errType},
		{name: "auth method not allowed", token: e.token(with(good, "authenticatedBy", "oauth_generic")), want: errAuthMethod},
		{name: "no auth method", token: e.token(with(good, "authenticatedBy", nil)), want: errAuthMethod},
		{name: "denied user", token: e.token(with(good, "username", "admin")), want: errUser},
		{name: "denied user other case", token: e.token(with(good, "username", "Admin")), want: errUser},
		{name: "empty username", token: e.token(with(good, "username", "")), want: errUser},
		{name: "no username", token: e.token(with(good, "username", nil)), want: errUser},
		{name: "blank username", token: e.token(with(good, "username", " ")), want: errUser},
		{name: "padded denied username", token: e.token(with(good, "username", "admin ")), want: errUser},
		{name: "control char in username", token: e.token(with(good, "username", "alice\r\nbob")), want: errUser},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := e.request(tc.token)
			if tc.req != nil {
				r = tc.req()
			}
			p, err := e.v.Authenticate(r)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if p != (Principal{}) {
				t.Fatalf("principal = %+v on rejection, want zero", p)
			}
		})
	}
}

func TestAudienceArrayAndSkew(t *testing.T) {
	e := newEnv(t, nil)
	good := realClaims(testStart)
	for name, c := range map[string]map[string]any{
		"audience array":      with(good, "aud", []string{"org:2", "org:1"}),
		"expired within skew": with(good, "exp", testStart.Add(-29*time.Second).Unix()),
		"nbf within skew":     with(good, "nbf", testStart.Add(29*time.Second).Unix()),
	} {
		if _, err := e.v.Authenticate(e.request(e.token(c))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestExpiresIsExactExp(t *testing.T) {
	e := newEnv(t, nil)
	// within the skew: accepted, and Expires still reports the claim itself.
	exp := float64(testStart.Unix()) - 12.25
	p, err := e.v.Authenticate(e.request(e.token(with(realClaims(testStart), "exp", exp))))
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	want := testStart.Add(-12250 * time.Millisecond)
	if !p.Expires.Equal(want) {
		t.Fatalf("expires = %v, want %v", p.Expires, want)
	}
}

func TestAllowlistDefaultLDAP(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.AllowedAuth = []string{"ldap"} })
	if _, err := e.v.Authenticate(e.request(e.token(realClaims(testStart)))); !errors.Is(err, errAuthMethod) {
		t.Fatalf("oauth login: err = %v, want %v", err, errAuthMethod)
	}
	if _, err := e.v.Authenticate(e.request(e.token(with(realClaims(testStart), "authenticatedBy", "ldap")))); err != nil {
		t.Fatalf("ldap login: %v", err)
	}
}

func TestLocalBindings(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.AllowedAuth = []string{"local", "ldap", "oauth_generic_oauth"}
		c.LocalUsers = []string{"uid1=alice", "uid2=bob", "uid3=Admin"}
	})
	for _, tc := range []struct {
		name, uid, login string
		method           any
		want             string
	}{
		{"no module", "uid1", "alice", nil, "local"},
		{"empty module", "uid2", "bob", "", "local"},
		{"password", "uid1", "alice", "password", "local"},
		{"unknown uid", "other", "alice", nil, ""},
		{"missing uid", "", "alice", nil, ""},
		{"changed login", "uid1", "bob", "", ""},
		{"different case", "uid1", "Alice", nil, ""},
		{"explicit local still needs a binding", "other", "alice", "local", ""},
		{"denied", "uid3", "Admin", nil, ""},
		{"unknown provider", "uid1", "alice", "other", ""},
		{"ldap", "uid4", "carol", "ldap", "ldap"},
		{"oauth", "uid5", "dave", "oauth_generic_oauth", "oauth_generic_oauth"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := with(realClaims(testStart), "authenticatedBy", tc.method)
			c["identifier"], c["username"] = tc.uid, tc.login
			p, err := e.v.Authenticate(e.request(e.token(c)))
			if tc.want == "" {
				if err == nil {
					t.Fatal("accepted unverified login")
				}
				return
			}
			if err != nil || p.Login != tc.login || p.AuthenticatedBy != tc.want {
				t.Fatalf("login = %q, method = %q, error = %v", p.Login, p.AuthenticatedBy, err)
			}
		})
	}
}

func TestKeyRotation(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.v.Authenticate(e.request(e.token(realClaims(testStart)))); err != nil {
		t.Fatalf("warm cache: %v", err)
	}
	oldPriv := e.key(testKid)
	newKid := "id-2027-01-es256"
	newPriv := e.addKey(newKid)
	e.dropKey(testKid)
	rotated := func() string { return sign(t, newPriv, realHeader(newKid), realClaims(e.clock.now())) }

	if _, err := e.v.Authenticate(e.request(rotated())); !errors.Is(err, errUnknownKey) {
		t.Fatalf("new kid inside throttle window: err = %v, want %v", err, errUnknownKey)
	}
	if got := e.hits.Load(); got != 1 {
		t.Fatalf("jwks hits inside throttle window = %d, want 1", got)
	}
	e.clock.advance(refetchInterval)
	if _, err := e.v.Authenticate(e.request(rotated())); err != nil {
		t.Fatalf("new kid after throttle window: %v", err)
	}
	if got := e.hits.Load(); got != 2 {
		t.Fatalf("jwks hits after rotation = %d, want 2", got)
	}
	// the refetch replaced the set, so the retired key no longer verifies.
	retired := sign(t, oldPriv, realHeader(testKid), realClaims(e.clock.now()))
	if _, err := e.v.Authenticate(e.request(retired)); !errors.Is(err, errUnknownKey) {
		t.Fatalf("retired kid: err = %v, want %v", err, errUnknownKey)
	}
}

func TestUnknownKidThrottle(t *testing.T) {
	e := newEnv(t, nil)
	priv := e.key(testKid)
	unknown := func() *http.Request {
		return e.request(sign(t, priv, realHeader("nope"), realClaims(e.clock.now())))
	}
	for i := range 3 {
		if _, err := e.v.Authenticate(unknown()); !errors.Is(err, errUnknownKey) {
			t.Fatalf("attempt %d: err = %v, want %v", i, err, errUnknownKey)
		}
		e.clock.advance(10 * time.Second)
	}
	if got := e.hits.Load(); got != 1 {
		t.Fatalf("jwks hits within a minute = %d, want 1", got)
	}
	e.clock.advance(refetchInterval)
	if _, err := e.v.Authenticate(unknown()); !errors.Is(err, errUnknownKey) {
		t.Fatalf("after window: err = %v, want %v", err, errUnknownKey)
	}
	if got := e.hits.Load(); got != 2 {
		t.Fatalf("jwks hits after a minute = %d, want 2", got)
	}
}

func TestJWKSDown(t *testing.T) {
	t.Run("cold cache, server closed", func(t *testing.T) {
		e := newEnv(t, nil)
		tok := e.token(realClaims(testStart))
		e.srv.Close()
		if _, err := e.v.Authenticate(e.request(tok)); !errors.Is(err, errJWKS) {
			t.Fatalf("err = %v, want %v", err, errJWKS)
		}
	})
	t.Run("cold cache, server error", func(t *testing.T) {
		e := newEnv(t, nil)
		e.setStatus(http.StatusInternalServerError)
		if _, err := e.v.Authenticate(e.request(e.token(realClaims(testStart)))); !errors.Is(err, errJWKS) {
			t.Fatalf("err = %v, want %v", err, errJWKS)
		}
		// the failed attempt counts against the throttle.
		e.setStatus(http.StatusOK)
		if _, err := e.v.Authenticate(e.request(e.token(realClaims(testStart)))); !errors.Is(err, errJWKS) {
			t.Fatalf("retry inside window: err = %v, want %v", err, errJWKS)
		}
		if got := e.hits.Load(); got != 1 {
			t.Fatalf("jwks hits inside window = %d, want 1", got)
		}
		e.clock.advance(refetchInterval)
		if _, err := e.v.Authenticate(e.request(e.token(realClaims(e.clock.now())))); err != nil {
			t.Fatalf("retry after window: %v", err)
		}
	})
	t.Run("cold cache, garbage body", func(t *testing.T) {
		e := newEnv(t, nil)
		e.publish([]byte("<html>"))
		if _, err := e.v.Authenticate(e.request(e.token(realClaims(testStart)))); !errors.Is(err, errJWKS) {
			t.Fatalf("err = %v, want %v", err, errJWKS)
		}
	})
	t.Run("warm cache, server closed", func(t *testing.T) {
		e := newEnv(t, nil)
		if _, err := e.v.Authenticate(e.request(e.token(realClaims(testStart)))); err != nil {
			t.Fatalf("warm cache: %v", err)
		}
		e.srv.Close()
		e.clock.advance(refetchInterval)
		if _, err := e.v.Authenticate(e.request(e.token(realClaims(e.clock.now())))); err != nil {
			t.Fatalf("known kid with server down: %v", err)
		}
		unknown := sign(t, e.key(testKid), realHeader("nope"), realClaims(e.clock.now()))
		if _, err := e.v.Authenticate(e.request(unknown)); !errors.Is(err, errJWKS) {
			t.Fatalf("unknown kid with server down: err = %v, want %v", err, errJWKS)
		}
		// a failed refetch keeps the cached keys.
		if _, err := e.v.Authenticate(e.request(e.token(realClaims(e.clock.now())))); err != nil {
			t.Fatalf("known kid after failed refetch: %v", err)
		}
	})
}

// known reports the result of a request carrying a token from the initial key.
func (e *testEnv) known() error {
	_, err := e.v.Authenticate(e.request(e.token(realClaims(e.clock.now()))))
	return err
}

func TestWithdrawnKeyAfterSoftTTL(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.known(); err != nil {
		t.Fatalf("warm cache: %v", err)
	}
	e.addKey("id-2027-01-es256")
	e.dropKey(testKid)
	// only known-kid traffic: the snapshot serves until it is defaultJWKSRefresh old.
	e.clock.advance(defaultJWKSRefresh - time.Second)
	if err := e.known(); err != nil {
		t.Fatalf("withdrawn kid before soft ttl: %v", err)
	}
	if got := e.hits.Load(); got != 1 {
		t.Fatalf("jwks hits before soft ttl = %d, want 1", got)
	}
	e.clock.advance(time.Second)
	if err := e.known(); !errors.Is(err, errUnknownKey) {
		t.Fatalf("withdrawn kid at soft ttl: err = %v, want %v", err, errUnknownKey)
	}
	if got := e.hits.Load(); got != 2 {
		t.Fatalf("jwks hits at soft ttl = %d, want 2", got)
	}
}

func TestRefreshFailureUntilHardTTL(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.known(); err != nil {
		t.Fatalf("warm cache: %v", err)
	}
	e.setStatus(http.StatusServiceUnavailable)
	e.clock.advance(defaultJWKSRefresh)
	if err := e.known(); err != nil {
		t.Fatalf("known kid after failed refresh: %v", err)
	}
	if got := e.hits.Load(); got != 2 {
		t.Fatalf("jwks hits after soft ttl = %d, want 2", got)
	}
	// every request past the throttle window retries and fails; the snapshot still serves.
	e.clock.advance(defaultJWKSMaxAge - defaultJWKSRefresh - time.Second)
	if err := e.known(); err != nil {
		t.Fatalf("known kid just before hard ttl: %v", err)
	}
	e.clock.advance(time.Second)
	if err := e.known(); !errors.Is(err, errJWKS) {
		t.Fatalf("known kid at hard ttl: err = %v, want %v", err, errJWKS)
	}
	// recovery: the next fetch past the throttle restores verification.
	e.setStatus(http.StatusOK)
	if err := e.known(); !errors.Is(err, errJWKS) {
		t.Fatalf("known kid inside throttle window after recovery: err = %v, want %v", err, errJWKS)
	}
	e.clock.advance(refetchInterval)
	hits := e.hits.Load()
	if err := e.known(); err != nil {
		t.Fatalf("known kid after recovery: %v", err)
	}
	if got := e.hits.Load(); got != hits+1 {
		t.Fatalf("jwks hits on recovery = %d, want %d", got, hits+1)
	}
	// the recovered snapshot is fresh again: no fetch for known kids.
	e.clock.advance(defaultJWKSRefresh - time.Second)
	if err := e.known(); err != nil || e.hits.Load() != hits+1 {
		t.Fatalf("fresh snapshot after recovery: err = %v, hits = %d", err, e.hits.Load())
	}
}

func TestRecoveryBeforeHardTTL(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.known(); err != nil {
		t.Fatalf("warm cache: %v", err)
	}
	e.setStatus(http.StatusInternalServerError)
	e.clock.advance(defaultJWKSRefresh)
	if err := e.known(); err != nil {
		t.Fatalf("known kid after failed refresh: %v", err)
	}
	e.setStatus(http.StatusOK)
	e.dropKey(testKid)
	e.clock.advance(refetchInterval)
	// the successful refresh replaces the set, so the withdrawn kid fails at once.
	if err := e.known(); !errors.Is(err, errUnknownKey) {
		t.Fatalf("withdrawn kid after recovery: err = %v, want %v", err, errUnknownKey)
	}
	if got := e.hits.Load(); got != 3 {
		t.Fatalf("jwks hits = %d, want 3", got)
	}
}

func TestSoftExpiryThrottleUnderConcurrency(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusBadGateway} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			e := newEnv(t, nil)
			if err := e.known(); err != nil {
				t.Fatalf("warm cache: %v", err)
			}
			e.setStatus(status)
			burst := func() int64 {
				var wg sync.WaitGroup
				var failed atomic.Int64
				for range 32 {
					wg.Go(func() {
						if err := e.known(); err != nil {
							failed.Add(1)
						}
					})
				}
				wg.Wait()
				return failed.Load()
			}
			e.clock.advance(defaultJWKSRefresh)
			if n := burst(); n != 0 {
				t.Fatalf("%d of 32 known-kid requests failed after soft ttl", n)
			}
			if got := e.hits.Load(); got != 2 {
				t.Fatalf("jwks hits after soft ttl burst = %d, want 2", got)
			}
			e.clock.advance(refetchInterval - time.Second)
			if n := burst(); n != 0 {
				t.Fatalf("%d of 32 known-kid requests failed inside throttle window", n)
			}
			want := int64(2)
			if status != http.StatusOK {
				// the snapshot is still stale, so the next window allows exactly one more fetch.
				e.clock.advance(time.Second)
				burst()
				want = 3
			}
			if got := e.hits.Load(); got != want {
				t.Fatalf("jwks hits = %d, want %d", got, want)
			}
		})
	}
}

func TestJWKSDurationOverrides(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.JWKSRefresh = 2 * time.Minute; c.JWKSMaxAge = 3 * time.Minute })
	if err := e.known(); err != nil {
		t.Fatalf("warm cache: %v", err)
	}
	e.setStatus(http.StatusInternalServerError)
	e.clock.advance(2 * time.Minute)
	if err := e.known(); err != nil || e.hits.Load() != 2 {
		t.Fatalf("at custom refresh: err = %v, hits = %d, want nil and 2", err, e.hits.Load())
	}
	e.clock.advance(time.Minute)
	if err := e.known(); !errors.Is(err, errJWKS) {
		t.Fatalf("at custom max age: err = %v, want %v", err, errJWKS)
	}
}

func TestUnusableJWKSEntries(t *testing.T) {
	e := newEnv(t, nil)
	priv := e.key(testKid)
	good := jwkOf(t, testKid, &priv.PublicKey)
	bad := func(k, v string) map[string]string {
		m := maps.Clone(good)
		m["kid"] = "bad-" + k
		m[k] = v
		return m
	}
	short := b64.EncodeToString(make([]byte, 31))
	offCurve := maps.Clone(good)
	offCurve["kid"] = "bad-curve-point"
	offCurve["y"] = good["x"]
	dupA, dupB := maps.Clone(good), jwkOf(t, "dup", &e.addKey("dup-src").PublicKey)
	dupA["kid"] = "dup"
	entries := []map[string]string{
		good, bad("kty", "RSA"), bad("crv", "P-384"), bad("alg", "RS256"), bad("use", "enc"),
		bad("x", short), bad("y", good["y"]+"="), offCurve, dupA, dupB,
	}
	raw, err := json.Marshal(map[string]any{"keys": entries})
	if err != nil {
		t.Fatal(err)
	}
	e.publish(raw)
	if _, err := e.v.Authenticate(e.request(e.token(realClaims(testStart)))); err != nil {
		t.Fatalf("good key among unusable ones: %v", err)
	}
	for _, kid := range []string{"bad-kty", "bad-crv", "bad-alg", "bad-use", "bad-x", "bad-y", "bad-curve-point", "dup"} {
		tok := sign(t, priv, realHeader(kid), realClaims(testStart))
		if _, err := e.v.Authenticate(e.request(tok)); !errors.Is(err, errUnknownKey) {
			t.Errorf("kid %s: err = %v, want %v", kid, err, errUnknownKey)
		}
	}
}

func TestConcurrentColdStart(t *testing.T) {
	e := newEnv(t, nil)
	tok := e.token(realClaims(testStart))
	var wg sync.WaitGroup
	var failed atomic.Int64
	for range 32 {
		wg.Go(func() {
			if _, err := e.v.Authenticate(e.request(tok)); err != nil {
				failed.Add(1)
			}
		})
	}
	wg.Wait()
	if n := failed.Load(); n != 0 {
		t.Fatalf("%d of 32 concurrent requests failed", n)
	}
	if got := e.hits.Load(); got != 1 {
		t.Fatalf("jwks hits = %d, want 1", got)
	}
}

func TestMiddleware(t *testing.T) {
	e := newEnv(t, nil)
	var got Principal
	var called, found bool
	h := e.v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		got, found = FromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, e.request(e.token(realClaims(testStart))))
	if rec.Code != http.StatusNoContent || !found || got.Login != "alice" {
		t.Fatalf("accepted request: code %d, principal %+v", rec.Code, got)
	}

	called = false
	tok := e.token(with(realClaims(testStart), "username", "admin"))
	r := e.request(tok)
	r.Header.Set("X-Grafana-User", "alice")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if called {
		t.Fatal("next handler called for a rejected request")
	}
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("content type = %q, want text/plain", ct)
	}
	body := rec.Body.String()
	for _, leak := range []string{"admin", "alice", e.secret, tok[:20], "org:1", "localhost"} {
		if strings.Contains(body, leak) {
			t.Fatalf("401 body %q contains %q", body, leak)
		}
	}
	if _, ok := FromContext(t.Context()); ok {
		t.Fatal("FromContext found a principal in a bare context")
	}
}

func TestNewValidation(t *testing.T) {
	valid := Config{
		WorkloadHeader: testHeader, WorkloadSecret: []byte(rand.Text()),
		JWKSURL: "http://grafana:3000/api/signing-keys/keys", Issuer: "http://grafana:3000/", Audience: "org:1",
		AllowedAuth: []string{"ldap"}, Now: time.Now, Client: &http.Client{Timeout: time.Second},
	}
	if _, err := New(valid); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"no header":             func(c *Config) { c.WorkloadHeader = "" },
		"no secret":             func(c *Config) { c.WorkloadSecret = nil },
		"no jwks url":           func(c *Config) { c.JWKSURL = "" },
		"relative jwks":         func(c *Config) { c.JWKSURL = "/api/signing-keys/keys" },
		"jwks file scheme":      func(c *Config) { c.JWKSURL = "file:///etc/keys" },
		"no issuer":             func(c *Config) { c.Issuer = "" },
		"no audience":           func(c *Config) { c.Audience = "" },
		"no allowlist":          func(c *Config) { c.AllowedAuth = nil },
		"empty allowlist":       func(c *Config) { c.AllowedAuth = []string{""} },
		"password only":         func(c *Config) { c.AllowedAuth = []string{"password"} },
		"local without users":   func(c *Config) { c.AllowedAuth = []string{"local"} },
		"users without local":   func(c *Config) { c.LocalUsers = []string{"uid1=alice"} },
		"no clock":              func(c *Config) { c.Now = nil },
		"no client":             func(c *Config) { c.Client = nil },
		"negative refresh":      func(c *Config) { c.JWKSRefresh = -time.Second },
		"max age below refresh": func(c *Config) { c.JWKSRefresh = time.Hour; c.JWKSMaxAge = time.Minute },
	} {
		c := valid
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: New accepted the config", name)
		}
	}
	valid.AllowedAuth = []string{"local"}
	for _, pairs := range [][]string{
		{"alice"}, {"=alice"}, {"uid1="}, {"uid1= alice"}, {"uid1=alice=bob"},
		{"uid1=alice", "uid1=bob"}, {"uid1=alice", "uid2=alice"},
	} {
		valid.LocalUsers = pairs
		if _, err := New(valid); err == nil {
			t.Errorf("accepted invalid local users %q", pairs)
		}
	}
}
