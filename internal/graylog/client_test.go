package graylog

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientSearchRetriesWithFreshSession(t *testing.T) {
	mux := http.NewServeMux()
	var sessions, searches atomic.Int32
	mux.HandleFunc("GET /api/system/sessions", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Lab-User") != "alice" || r.Header.Get("X-Requested-By") != "grayloki" || r.Header.Get("Authorization") != "" {
			t.Error("session request has incorrect authentication headers")
		}
		fmt.Fprintf(w, `{"is_valid":true,"session_id":"fake-%d"}`, sessions.Add(1))
	})
	mux.HandleFunc("POST /api/search/messages", func(w http.ResponseWriter, r *http.Request) {
		attempt := searches.Add(1)
		assertBasicAuth(t, r, fmt.Sprintf("fake-%d", attempt))
		if r.Header.Get("X-Lab-User") != "" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("search request has incorrect authentication or content-type headers")
		}
		var request MessagesRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode search request: %v", err)
		}
		if request.Query != "facility:app" || request.From != 20 || request.Size != 10 ||
			request.Sort != "timestamp" || request.SortOrder != "desc" ||
			len(request.Fields) != 2 || len(request.Streams) != 1 {
			t.Error("wrong search request")
		}
		if attempt == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(w, `{
			"schema":[{"column_type":"field","name":"field: message","field":"message"},{"column_type":"field","name":"field: level","field":"level"}],
			"datarows":[["fixture",9007199254740993],[null]],
			"metadata":{"effective_timerange":{"type":"absolute","from":"2026-12-10T00:00:00Z","to":"2026-12-10T01:00:00Z"}}
		}`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	client := NewClient(server.URL+"/", "X-Lab-User", server.Client())

	result, err := client.Search(t.Context(), "alice", MessagesRequest{
		Query: "facility:app", Streams: []string{"stream-id"}, Fields: []string{"message", "level"},
		Timerange: sampleTimerange(),
		Sort:      "timestamp", SortOrder: "desc", From: 20, Size: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sessions.Load() != 2 || searches.Load() != 2 {
		t.Fatalf("got %d sessions and %d searches, want 2 each", sessions.Load(), searches.Load())
	}
	if got, ok := result.Value(result.Datarows[0], "field: level"); !ok || got != json.Number("9007199254740993") {
		t.Fatalf("numeric cell = %v (%T)", got, got)
	}
	if got, ok := result.Value(result.Datarows[1], "message"); !ok || got != nil {
		t.Fatalf("null cell = (%v, %t), want (nil, true)", got, ok)
	}
	if _, ok := result.Value(result.Datarows[1], "level"); ok {
		t.Fatal("short row unexpectedly contains level")
	}
	if _, ok := result.Value(result.Datarows[0], "missing"); ok {
		t.Fatal("unexpected column")
	}
	if !result.Metadata.EffectiveTimerange.From.Equal(sampleTimerange().From) {
		t.Fatal("effective timerange was not decoded")
	}
}

func TestClientAggregateEncoding(t *testing.T) {
	rng := sampleTimerange()
	location := time.FixedZone("fixture", 4*60*60)
	rng.From, rng.To = rng.From.In(location), rng.To.In(location)
	input := AggregateRequest{
		Query: "*", Timerange: rng,
		GroupBy: []Grouping{{Field: "timestamp", Timeunit: "1s"}, {Field: "facility", Limit: 15}},
		Metrics: []Metric{{Function: "count"}, {Function: "sum", Field: "gl2_accounted_message_size"}},
	}
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"query":"*","timerange":{"type":"absolute","from":"2026-12-10T00:00:00Z","to":"2026-12-10T01:00:00Z"},"group_by":[{"field":"timestamp","timeunit":"1s"},{"field":"facility","limit":15}],"metrics":[{"function":"count"},{"function":"sum","field":"gl2_accounted_message_size"}]}`
	if string(body) != want {
		t.Fatalf("aggregate encoding = %s, want %s", body, want)
	}
}

func TestClientErrorResponses(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		body       string
		want       error
		diagnostic string
		attempts   int32
	}{
		{name: "unauthorized", status: 401, want: ErrUnauthenticated, attempts: 2},
		{name: "refused", status: 400, body: `{"type":"ApiError","message":"fake-secret"}`, want: ErrRefused, attempts: 1},
		{name: "stream permission", status: 403, body: `{"type":"MissingStreamPermission"}`, want: ErrForbidden, attempts: 1},
		{name: "other forbidden", status: 403, body: `{"type":"ApiError","message":"fake-secret"}`, diagnostic: "HTTP 403 (body type ApiError)", attempts: 1},
		{name: "oversize", status: 502, body: strings.Repeat("fake-secret", 2048), diagnostic: "HTTP 502 (body withheld)", attempts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("GET /api/system/sessions", func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, `{"is_valid":true,"session_id":"fake-secret"}`)
			})
			var calls atomic.Int32
			mux.HandleFunc("GET /api/streams", func(w http.ResponseWriter, r *http.Request) {
				assertBasicAuth(t, r, "fake-secret")
				calls.Add(1)
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)

			_, err := NewClient(server.URL, "", server.Client()).Streams(t.Context(), "alice")
			if tc.want != nil {
				if !errors.Is(err, tc.want) {
					t.Errorf("got %v, want %v", err, tc.want)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.diagnostic) || errors.Is(err, ErrForbidden) {
				t.Errorf("wrong HTTP error for %s", tc.name)
			}
			if err != nil && strings.Contains(err.Error(), "fake-secret") {
				t.Error("HTTP error exposes a session credential")
			}
			if calls.Load() != tc.attempts {
				t.Errorf("made %d calls, want %d", calls.Load(), tc.attempts)
			}
		})
	}
}

func TestClientLateUnauthorizedKeepsReplacementSession(t *testing.T) {
	mux := http.NewServeMux()
	var sessions, oldRequests atomic.Int32
	mux.HandleFunc("GET /api/system/sessions", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"is_valid":true,"session_id":"fake-%d"}`, sessions.Add(1))
	})
	firstRequest := make(chan struct{})
	releaseFirst := make(chan struct{})
	mux.HandleFunc("GET /api/streams", func(w http.ResponseWriter, r *http.Request) {
		user, _, _ := r.BasicAuth()
		if user == "fake-1" {
			if oldRequests.Add(1) == 1 {
				close(firstRequest)
				select {
				case <-releaseFirst:
				case <-r.Context().Done():
					return
				}
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		assertBasicAuth(t, r, "fake-2")
		io.WriteString(w, `{"streams":[{"id":"app-id","title":"app"}]}`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	client := NewClient(server.URL, "", server.Client())
	result := make(chan error, 1)
	go func() {
		_, err := client.Streams(t.Context(), "alice")
		result <- err
	}()
	<-firstRequest
	streams, err := client.Streams(t.Context(), "alice")
	close(releaseFirst)
	if err != nil || len(streams) != 1 || streams[0] != (Stream{ID: "app-id", Title: "app"}) {
		t.Fatalf("replacement session failed: %v", err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if sessions.Load() != 2 {
		t.Fatalf("issued %d sessions, want 2", sessions.Load())
	}
}

func sampleTimerange() Timerange {
	from := time.Date(2026, time.December, 10, 0, 0, 0, 0, time.UTC)
	return Timerange{From: from, To: from.Add(time.Hour)}
}

func assertBasicAuth(t *testing.T, r *http.Request, wantSession string) {
	t.Helper()
	user, password, ok := r.BasicAuth()
	if !ok || user != wantSession || password != "session" {
		t.Error("request has incorrect session credentials")
	}
}
