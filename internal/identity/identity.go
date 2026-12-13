// Package identity authenticates grayloki requests: the workload secret sent by
// the grafana datasource and the X-Grafana-Id token grafana signs for the user.
// every check fails closed; see docs/design.md "Identity (fail closed)".
package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
)

// IDHeader carries the user token grafana signs; X-Grafana-User is never read.
const IDHeader = "X-Grafana-Id"

const clockSkew = 30 * time.Second

// maxExp bounds exp to seconds a float64 holds exactly and time.Unix accepts.
const maxExp = 1 << 53

// rejection reasons; they name a check, never a token, secret or claim value.
var (
	errWorkload   = errors.New("workload secret mismatch")
	errNoToken    = errors.New("missing or repeated id token")
	errMalformed  = errors.New("malformed id token")
	errAlg        = errors.New("unsupported id token algorithm")
	errUnknownKey = errors.New("unknown id token key")
	errJWKS       = errors.New("signing keys unavailable")
	errSignature  = errors.New("invalid id token signature")
	errIssuer     = errors.New("id token issuer mismatch")
	errAudience   = errors.New("id token audience mismatch")
	errExpired    = errors.New("id token expired or not yet valid")
	errType       = errors.New("id token is not a user token")
	errAuthMethod = errors.New("authentication method not allowed")
	errUser       = errors.New("user missing or denied")
)

// Principal is the verified grafana user a request acts for.
type Principal struct {
	Subject         string // sub, such as "user:2"
	Login           string // username; the graylog username
	Email           string
	Org             string // the verified audience, such as "org:1"
	AuthenticatedBy string
	Expires         time.Time // the verified exp claim, without skew
}

// Config holds everything a Verifier needs; DenyUsers, Logger and the JWKS
// durations are optional, every other field is required.
type Config struct {
	WorkloadHeader string
	WorkloadSecret []byte
	JWKSURL        string        // <grafana>/api/signing-keys/keys
	Issuer         string        // grafana root_url
	Audience       string        // org:<id>
	AllowedAuth    []string      // local or exact external authenticatedBy values
	LocalUsers     []string      // grafana uid=login pairs
	DenyUsers      []string      // usernames always rejected, matched case-insensitively
	JWKSRefresh    time.Duration // snapshot age that starts a refetch; 5m when zero
	JWKSMaxAge     time.Duration // snapshot age past which every token is rejected; 1h when zero
	Now            func() time.Time
	Client         *http.Client
	Logger         *slog.Logger
}

// Verifier authenticates requests against a Config.
type Verifier struct {
	header     string
	secretSum  [sha256.Size]byte
	issuer     string
	audience   string
	allowed    []string
	localUsers map[string]string
	denied     []string
	now        func() time.Time
	logger     *slog.Logger
	keys       *keySet
}

// New validates cfg and returns a Verifier; signing keys are fetched on first use.
func New(cfg Config) (*Verifier, error) {
	switch {
	case cfg.WorkloadHeader == "":
		return nil, errors.New("identity: workload header name is empty")
	case len(cfg.WorkloadSecret) == 0:
		return nil, errors.New("identity: workload secret is empty")
	case cfg.Issuer == "":
		return nil, errors.New("identity: issuer is empty")
	case cfg.Audience == "":
		return nil, errors.New("identity: audience is empty")
	case cfg.Now == nil:
		return nil, errors.New("identity: clock is nil")
	case cfg.Client == nil:
		return nil, errors.New("identity: http client is nil")
	}
	u, err := url.Parse(cfg.JWKSURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("identity: jwks url %q is not an absolute http(s) url", cfg.JWKSURL)
	}
	refresh, maxAge := cfg.JWKSRefresh, cfg.JWKSMaxAge
	if refresh == 0 {
		refresh = defaultJWKSRefresh
	}
	if maxAge == 0 {
		maxAge = defaultJWKSMaxAge
	}
	if refresh < 0 || maxAge < refresh {
		return nil, errors.New("identity: jwks refresh must be positive and not above the jwks max age")
	}
	allowed := nonEmpty(cfg.AllowedAuth)
	if len(allowed) == 0 {
		return nil, errors.New("identity: no authenticatedBy value is allowed")
	}
	if slices.Contains(allowed, "password") {
		return nil, errors.New("identity: replace password in GRAYLOKI_ALLOWED_AUTH with local and configure GRAYLOKI_LOCAL_USERS")
	}
	if slices.Contains(allowed, "local") != (len(cfg.LocalUsers) > 0) {
		return nil, errors.New("identity: configure GRAYLOKI_LOCAL_USERS and local in GRAYLOKI_ALLOWED_AUTH together")
	}
	localUsers := make(map[string]string, len(cfg.LocalUsers))
	logins := make(map[string]bool, len(cfg.LocalUsers))
	for _, pair := range cfg.LocalUsers {
		uid, login, ok := strings.Cut(pair, "=")
		if !ok || !plainLogin(uid) || !plainLogin(login) || strings.Contains(login, "=") {
			return nil, errors.New("identity: expected uid=login pairs in GRAYLOKI_LOCAL_USERS")
		}
		if localUsers[uid] != "" || logins[login] {
			return nil, errors.New("identity: duplicate uid or login in GRAYLOKI_LOCAL_USERS")
		}
		localUsers[uid] = login
		logins[login] = true
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Verifier{
		header:     cfg.WorkloadHeader,
		secretSum:  sha256.Sum256(cfg.WorkloadSecret),
		issuer:     cfg.Issuer,
		audience:   cfg.Audience,
		allowed:    allowed,
		localUsers: localUsers,
		denied:     nonEmpty(cfg.DenyUsers),
		now:        cfg.Now,
		logger:     logger,
		keys: &keySet{
			url: cfg.JWKSURL, client: cfg.Client, now: cfg.Now, logger: logger,
			refresh: refresh, maxAge: maxAge,
		},
	}, nil
}

func nonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Authenticate runs the checks in the order of the design: workload secret,
// token signature, claims. Any error means the request must be rejected.
func (v *Verifier) Authenticate(r *http.Request) (Principal, error) {
	if !v.workloadOK(r.Header.Values(v.header)) {
		return Principal{}, errWorkload
	}
	ids := r.Header.Values(IDHeader)
	if len(ids) != 1 {
		return Principal{}, errNoToken
	}
	c, err := v.verifyToken(r.Context(), ids[0])
	if err != nil {
		return Principal{}, err
	}
	return v.checkClaims(c)
}

// workloadOK compares digests so neither the value nor its length leaks through timing.
func (v *Verifier) workloadOK(values []string) bool {
	if len(values) != 1 {
		return false
	}
	got := sha256.Sum256([]byte(values[0]))
	return subtle.ConstantTimeCompare(got[:], v.secretSum[:]) == 1
}

func (v *Verifier) checkClaims(c claims) (Principal, error) {
	if c.Iss != v.issuer {
		return Principal{}, errIssuer
	}
	if !slices.Contains(c.Aud, v.audience) {
		return Principal{}, errAudience
	}
	now := float64(v.now().UnixNano()) / 1e9
	skew := clockSkew.Seconds()
	if c.Exp == nil || *c.Exp > maxExp || now >= *c.Exp+skew || (c.Nbf != nil && now+skew < *c.Nbf) {
		return Principal{}, errExpired
	}
	if c.Type != "user" {
		return Principal{}, errType
	}
	// grafana can omit the auth module for a local browser session.
	// a mutable login alone cannot establish the graylog identity.
	switch c.AuthenticatedBy {
	case "", "password", "local":
		login, ok := v.localUsers[c.Identifier]
		if !ok || login != c.Username {
			return Principal{}, errAuthMethod
		}
		c.AuthenticatedBy = "local"
	default:
		if !slices.Contains(v.allowed, c.AuthenticatedBy) {
			return Principal{}, errAuthMethod
		}
	}
	if !plainLogin(c.Username) || slices.ContainsFunc(v.denied, func(d string) bool { return strings.EqualFold(d, c.Username) }) {
		return Principal{}, errUser
	}
	return Principal{
		Subject:         c.Sub,
		Login:           c.Username,
		Email:           c.Email,
		Org:             v.audience,
		AuthenticatedBy: c.AuthenticatedBy,
		Expires:         unixTime(*c.Exp),
	}, nil
}

func unixTime(sec float64) time.Time {
	whole, frac := math.Modf(sec)
	return time.Unix(int64(whole), int64(math.Round(frac*1e9)))
}

// plainLogin rejects names a header could carry differently from how they were
// checked: empty, padded with spaces, or holding control characters.
func plainLogin(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}

type ctxKey struct{}

// FromContext returns the Principal stored by Middleware.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// Middleware answers 401 with a fixed plain-text body on any failure and
// otherwise passes the request on with its Principal in the context.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := v.Authenticate(r)
		if err != nil {
			v.logger.LogAttrs(r.Context(), slog.LevelInfo, "request rejected",
				slog.String("reason", err.Error()), slog.String("method", r.Method), slog.String("path", r.URL.Path))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}
