package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

const (
	refetchInterval = time.Minute
	// defaults for Config.JWKSRefresh and Config.JWKSMaxAge.
	defaultJWKSRefresh = 5 * time.Minute
	defaultJWKSMaxAge  = time.Hour
	fetchTimeout       = 5 * time.Second
	maxJWKSBytes       = 1 << 20
)

// keySet caches grafana's signing keys by kid. A snapshot older than refresh,
// or a kid it lacks, starts a fetch, at most one per refetchInterval; a snapshot
// older than maxAge verifies nothing until a fetch succeeds.
type keySet struct {
	url     string
	client  *http.Client
	now     func() time.Time
	logger  *slog.Logger
	refresh time.Duration
	maxAge  time.Duration

	// mu is held across a fetch so concurrent requests wait for its result
	// instead of failing against the throttle.
	mu        sync.Mutex
	keys      map[string]*ecdsa.PublicKey
	loaded    time.Time // last successful fetch
	attempted time.Time // last fetch, successful or not
}

func (s *keySet) lookup(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	_, known := s.keys[kid]
	fresh := !s.loaded.IsZero() && now.Sub(s.loaded) < s.refresh
	throttled := !s.attempted.IsZero() && now.Sub(s.attempted) < refetchInterval
	failed := false
	if (!known || !fresh) && !throttled {
		s.attempted = now
		keys, err := s.fetch(ctx)
		if err != nil {
			s.logger.LogAttrs(ctx, slog.LevelWarn, "signing key fetch failed", slog.String("error", err.Error()))
			failed = true
		} else {
			// the whole set is replaced, so a withdrawn kid stops verifying at once.
			s.keys, s.loaded = keys, now
		}
	}
	if s.loaded.IsZero() || now.Sub(s.loaded) >= s.maxAge {
		return nil, errJWKS
	}
	if k, ok := s.keys[kid]; ok {
		return k, nil
	}
	if failed {
		return nil, errJWKS
	}
	return nil, errUnknownKey
}

// fetch is detached from the caller's cancellation: the throttle is shared,
// so one aborted request must not cost every other request a minute.
func (s *keySet) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, fmt.Errorf("jwks request: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwks fetch: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch: status %d", resp.StatusCode)
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("jwks decode: %v", err)
	}
	keys := make(map[string]*ecdsa.PublicKey, len(doc.Keys))
	dup := make(map[string]bool)
	for _, k := range doc.Keys {
		pub, err := k.publicKey()
		if err != nil {
			continue
		}
		if _, seen := keys[k.Kid]; seen {
			dup[k.Kid] = true
		}
		keys[k.Kid] = pub
	}
	// an ambiguous kid verifies nothing.
	for kid := range dup {
		delete(keys, kid)
	}
	return keys, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// publicKey accepts only P-256 signing keys usable for ES256.
func (k jwk) publicKey() (*ecdsa.PublicKey, error) {
	if k.Kid == "" || k.Kty != "EC" || k.Crv != "P-256" ||
		(k.Alg != "" && k.Alg != "ES256") || (k.Use != "" && k.Use != "sig") {
		return nil, errors.New("not an es256 signing key")
	}
	x, errX := b64.DecodeString(k.X)
	y, errY := b64.DecodeString(k.Y)
	if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("bad p-256 coordinates")
	}
	point := make([]byte, 0, 65)
	point = append(point, 4)
	point = append(point, x...)
	point = append(point, y...)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
}
