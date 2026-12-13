package graylog

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
)

type SessionBroker struct {
	baseURL       string
	trustedHeader string
	http          http.Client

	mu       sync.Mutex
	sessions map[string]*session
}

type session struct {
	// closing done publishes the result to waiters.
	done  chan struct{}
	id    string
	err   error
	retry bool
}

func NewSessionBroker(baseURL, trustedHeader string, client *http.Client) *SessionBroker {
	if trustedHeader == "" {
		trustedHeader = "Remote-User"
	}
	httpClient := http.Client{Timeout: 30 * time.Second}
	if client != nil {
		httpClient = *client
	}
	// the shared client carries only the credentials set on each request.
	httpClient.Jar = nil
	// keep the trusted identity and session credentials on the configured endpoint.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &SessionBroker{
		baseURL:       strings.TrimRight(baseURL, "/"),
		trustedHeader: trustedHeader,
		http:          httpClient,
		sessions:      make(map[string]*session),
	}
}

func (b *SessionBroker) Get(ctx context.Context, login string) (string, error) {
	s, err := b.get(ctx, login)
	if err != nil {
		return "", err
	}
	return s.id, nil
}

func (b *SessionBroker) get(ctx context.Context, login string) (*session, error) {
	if login == "" {
		return nil, ErrUnauthenticated
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b.mu.Lock()
		s, exists := b.sessions[login]
		if !exists {
			s = &session{done: make(chan struct{})}
			b.sessions[login] = s
		}
		b.mu.Unlock()

		if !exists {
			s.id, s.err = b.issue(ctx, login)
			b.mu.Lock()
			s.retry = b.sessions[login] != s || (s.err != nil && ctx.Err() != nil)
			if s.err != nil && b.sessions[login] == s {
				delete(b.sessions, login)
			}
			close(s.done)
			b.mu.Unlock()
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.done:
			if !s.retry {
				return s, s.err
			}
		}
	}
}

func (b *SessionBroker) Invalidate(login string) {
	b.invalidate(login, nil)
}

func (b *SessionBroker) invalidate(login string, rejected *session) {
	b.mu.Lock()
	defer b.mu.Unlock()
	// a late 401 for an old session must not evict another request's replacement.
	if rejected == nil || b.sessions[login] == rejected {
		delete(b.sessions, login)
	}
}

func (b *SessionBroker) issue(ctx context.Context, login string) (string, error) {
	var result struct {
		ID    string `json:"session_id"`
		Valid bool   `json:"is_valid"`
	}
	err := b.do(ctx, http.MethodGet, "/api/system/sessions", login, nil, nil, &result)
	if err != nil {
		return "", err
	}
	if !result.Valid || result.ID == "" {
		return "", ErrUnauthenticated
	}
	return result.ID, nil
}
