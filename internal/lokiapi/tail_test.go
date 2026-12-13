package lokiapi

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"

	"grayloki/internal/graylog"
	"grayloki/internal/identity"
	"grayloki/internal/translate"
)

// tailEnv runs the tail endpoint behind the real identity middleware with a
// fake Graylog and JWKS, all on the in-memory network of a synctest bubble, so
// time is the bubble's fake clock.
type tailEnv struct {
	t       *testing.T
	graylog *qtGraylog
	signer  *qtEnv
	tails   *Tails
	stop    context.CancelFunc
	client  *http.Client
	logs    *tailLog
}

// tailLog collects the log lines of the tail endpoint.
type tailLog struct {
	mu sync.Mutex
	sb strings.Builder
}

func (l *tailLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sb.Write(p)
}

func (l *tailLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sb.String()
}

// tailEnvConfig sets the fake Graylog's rows and per-request latency, the scan
// limit (1000 when zero), the search sizes (the api's own when zero) and how
// much of a search's range Graylog covers (all of it when zero).
type tailEnvConfig struct {
	messages  []qtMessage
	latency   time.Duration
	scanLimit int
	pageSize  int
	tieWindow int
	lateness  time.Duration
	narrow    time.Duration
}

func newTailEnv(t *testing.T, cfg tailEnvConfig) *tailEnv {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding
	jwks := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		qtWriteJSON(t, w, map[string]any{"keys": []map[string]string{{
			"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
			"x": b64.EncodeToString(pub[1:33]), "y": b64.EncodeToString(pub[33:]),
		}}})
	}))
	jwksClient := jwks.Client()
	gl := &qtGraylog{
		t: t, messages: cfg.messages,
		readable: map[string][]string{"alice": {"s-app"}, "bob": {"s-app", "s-audit"}},
		fail:     map[string]int{}, failBody: map[string]string{},
		narrow: cfg.narrow,
	}
	glServer := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(cfg.latency)
		gl.ServeHTTP(w, r)
	}))
	glClient := glServer.Client()
	verifier, err := identity.New(identity.Config{
		WorkloadHeader: "X-Grayloki-Workload",
		WorkloadSecret: []byte(qtSecret),
		JWKSURL:        jwks.URL + "/api/signing-keys/keys",
		Issuer:         "http://localhost:3000/",
		Audience:       "org:1",
		AllowedAuth:    []string{"oauth_generic_oauth"},
		Now:            time.Now,
		Client:         jwksClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	mux := http.NewServeMux()
	logs := &tailLog{}
	tails := RegisterTail(ctx, mux, graylog.NewClient(glServer.URL, "Remote-User", glClient), TailOptions{
		QueryOptions: QueryOptions{
			Model:  translate.Model{ServiceField: "service", LabelFields: []string{"facility"}},
			Limits: translate.Limits{ScanLimit: cmp.Or(cfg.scanLimit, 1000)},
			Now:    time.Now,
			Logger: slog.New(slog.NewTextHandler(logs, nil)),
		},
		Poll:     time.Second,
		Lateness: cfg.lateness,
	})
	tails.api.pageSize = cmp.Or(cfg.pageSize, tails.api.pageSize)
	tails.api.tieWindow = cmp.Or(cfg.tieWindow, tails.api.tieWindow)
	srv := httptest.NewTestServer(t, verifier.Middleware(mux))
	return &tailEnv{t: t, graylog: gl, signer: &qtEnv{t: t, key: key}, tails: tails, stop: stop, client: srv.Client(), logs: logs}
}

// shutdown ends the server context and waits for every socket, as main does.
func (e *tailEnv) shutdown() {
	e.t.Helper()
	e.stop()
	if err := e.tails.Wait(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
}

// update changes the fake Graylog's rows once every goroutine of the bubble is
// blocked, so no search reads the slice meanwhile; the lock, which every
// request of the fake Graylog takes before searching, orders the change before
// later reads.
func (e *tailEnv) update(change func([]qtMessage) []qtMessage) {
	synctest.Wait()
	e.graylog.mu.Lock()
	defer e.graylog.mu.Unlock()
	e.graylog.messages = change(e.graylog.messages)
}

func (e *tailEnv) add(messages ...qtMessage) {
	e.update(func(rows []qtMessage) []qtMessage { return append(rows, messages...) })
}

func (e *tailEnv) header(login string, flags string) http.Header {
	h := http.Header{}
	if login != "" {
		h.Set("X-Grayloki-Workload", qtSecret)
		h.Set(identity.IDHeader, e.signer.token(login))
	}
	if flags != "" {
		h.Set("X-Loki-Response-Encoding-Flags", flags)
	}
	return h
}

// tailFrame is a decoded tail frame.
type tailFrame struct {
	Streams []struct {
		Stream map[string]string   `json:"stream"`
		Values [][]json.RawMessage `json:"values"`
	} `json:"streams"`
	Dropped []struct {
		Timestamp string            `json:"timestamp"`
		Labels    map[string]string `json:"labels"`
	} `json:"dropped_entries"`
	EncodingFlags []string `json:"encodingFlags"`
}

// lines lists the lines of a frame in stream and entry order.
func (f tailFrame) lines(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, s := range f.Streams {
		for _, v := range s.Values {
			var line string
			if err := json.Unmarshal(v[1], &line); err != nil {
				t.Fatal(err)
			}
			out = append(out, line)
		}
	}
	return out
}

// tailClient reads frames into a channel, so a test can wait for one with a
// fake-clock timeout without cancelling the read, which closes the socket.
type tailClient struct {
	conn   *websocket.Conn
	start  time.Time // before the dial, when the token was signed
	frames chan tailFrame
	err    error // the read error, set before frames closes
}

func (e *tailEnv) open(login string, params url.Values, flags string) *tailClient {
	e.t.Helper()
	start := time.Now()
	conn, resp, err := websocket.Dial(e.t.Context(), "ws://grayloki/loki/api/v1/tail?"+params.Encode(), &websocket.DialOptions{
		HTTPClient: e.client,
		HTTPHeader: e.header(login, flags),
	})
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		e.t.Fatalf("dial tail: status %d: %v", status, err)
	}
	c := &tailClient{conn: conn, start: start, frames: make(chan tailFrame, 64)}
	go func() {
		defer close(c.frames)
		defer conn.CloseNow()
		for {
			_, payload, err := conn.Read(e.t.Context())
			if err != nil {
				c.err = err
				return
			}
			var f tailFrame
			if err := json.Unmarshal(payload, &f); err != nil {
				e.t.Errorf("decode frame %s: %v", payload, err)
			}
			c.frames <- f
		}
	}()
	return c
}

// next waits up to d of fake time for a frame and reports when it came.
func (c *tailClient) next(t *testing.T, d time.Duration) (tailFrame, time.Duration, bool) {
	t.Helper()
	select {
	case f, ok := <-c.frames:
		return f, time.Since(c.start), ok
	case <-time.After(d):
		return tailFrame{}, 0, false
	}
}

// closed drains frames until the server closes and returns the close status
// and when it came.
func (c *tailClient) closed() (websocket.StatusCode, time.Duration) {
	for range c.frames {
	}
	return websocket.CloseStatus(c.err), time.Since(c.start)
}

func tailParams(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

func tailAuditMsg(ts time.Time, id, line string) qtMessage {
	m := qtMsg(ts, id, line)
	m.stream = "s-audit"
	return m
}

func TestTailBacklogThenPolls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Now()
		e := newTailEnv(t, tailEnvConfig{messages: []qtMessage{
			qtMsg(t0.Add(-61*time.Minute), "m0", "before the default start"),
			qtMsg(t0.Add(-30*time.Minute), "m1", "first"),
			qtMsg(t0.Add(-10*time.Minute), "m2", "second"),
			tailAuditMsg(t0.Add(-5*time.Minute), "a1", "AUDIT old"),
		}})
		c := e.open("alice", tailParams("query", `{service_name="web"}`), "")
		f, at, ok := c.next(t, time.Second)
		if !ok || at != 0 {
			t.Fatalf("backlog frame: ok %v at %v", ok, at)
		}
		if got, want := f.lines(t), []string{"first", "second"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("backlog lines %q, want %q", got, want)
		}

		// a late row in the cursor's millisecond, a new row and an audit row alice cannot read.
		e.add(
			qtMsg(t0.Add(-10*time.Minute), "m2b", "second, indexed late"),
			qtMsg(t0.Add(500*time.Millisecond), "m3", "third"),
			tailAuditMsg(t0.Add(600*time.Millisecond), "a2", "AUDIT new"),
		)
		f, at, ok = c.next(t, 5*time.Second)
		if !ok || at != time.Second {
			t.Fatalf("poll frame: ok %v at %v, want at 1s", ok, at)
		}
		if got, want := f.lines(t), []string{"second, indexed late", "third"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("poll lines %q, want %q", got, want)
		}
		if f, _, ok := c.next(t, 5*time.Second); ok {
			t.Fatalf("unexpected frame with lines %q", f.lines(t))
		}
		e.shutdown()
	})
}

// TestTailLateIndexedRow indexes a row after a newer one: a poll searches
// again from lateness before the newest row, so the older row is still sent,
// and nothing is sent twice, nor a backlog row left out by the limit.
func TestTailLateIndexedRow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Now()
		e := newTailEnv(t, tailEnvConfig{lateness: 30 * time.Second, messages: []qtMessage{
			qtMsg(t0.Add(-5*time.Second), "b1", "backlog beyond the limit"),
			qtMsg(t0.Add(-3*time.Second), "b2", "backlog"),
		}})
		c := e.open("alice", tailParams("query", `{service_name="web"}`, "limit", "1"), "")
		for i, step := range []struct {
			add  []qtMessage
			want []string
		}{
			{nil, []string{"backlog"}},
			{[]qtMessage{qtMsg(t0.Add(500*time.Millisecond), "n1", "newer")}, []string{"newer"}},
			{[]qtMessage{qtMsg(t0.Add(200*time.Millisecond), "n0", "older, indexed late")}, []string{"older, indexed late"}},
		} {
			e.add(step.add...)
			f, _, ok := c.next(t, 5*time.Second)
			if !ok {
				t.Fatalf("step %d: no frame", i)
			}
			if got := f.lines(t); !reflect.DeepEqual(got, step.want) {
				t.Fatalf("step %d: lines %q, want %q", i, got, step.want)
			}
		}
		if f, _, ok := c.next(t, 5*time.Second); ok {
			t.Fatalf("unexpected frame with lines %q", f.lines(t))
		}
		e.shutdown()
	})
}

// TestTailBacklogScanLimitSetsFloor ends the backlog at the scan limit inside
// the lateness window: the older row it left unread is not new, so polls never
// send it.
func TestTailBacklogScanLimitSetsFloor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Now()
		e := newTailEnv(t, tailEnvConfig{scanLimit: 2, lateness: 30 * time.Second, messages: []qtMessage{
			qtMsg(t0.Add(-6*time.Second), "o", "match old"),
			qtMsg(t0.Add(-3*time.Second), "a", "skip a"),
			qtMsg(t0.Add(-2*time.Second), "b", "skip b"),
		}})
		c := e.open("alice", tailParams("query", `{service_name="web"} |= "match"`), "")
		e.add(qtMsg(t0.Add(500*time.Millisecond), "n", "match new"))
		f, _, ok := c.next(t, 5*time.Second)
		if !ok {
			t.Fatal("no frame")
		}
		if got, want := f.lines(t), []string{"match new"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("lines %q, want %q", got, want)
		}
		if f, _, ok := c.next(t, 5*time.Second); ok {
			t.Fatalf("unexpected frame with lines %q", f.lines(t))
		}
		e.shutdown()
	})
}

func TestTailDroppedEntriesAndCategorizedLabels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Now()
		e := newTailEnv(t, tailEnvConfig{})
		c := e.open("alice", tailParams("query", `{service_name="web"}`, "limit", "1"), "categorize-labels")
		e.add(
			qtMsg(t0.Add(100*time.Millisecond), "n1", "one"),
			qtMsg(t0.Add(200*time.Millisecond), "n2", "two"),
			qtMsg(t0.Add(300*time.Millisecond), "n3", "three"),
		)
		f, at, ok := c.next(t, 5*time.Second)
		if !ok || at != time.Second {
			t.Fatalf("frame: ok %v at %v, want at 1s", ok, at)
		}
		if got, want := f.lines(t), []string{"one"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("lines %q, want %q", got, want)
		}
		if !reflect.DeepEqual(f.EncodingFlags, []string{"categorize-labels"}) {
			t.Errorf("encodingFlags %q", f.EncodingFlags)
		}
		var meta struct {
			StructuredMetadata map[string]string `json:"structuredMetadata"`
		}
		if v := f.Streams[0].Values[0]; len(v) != 3 || json.Unmarshal(v[2], &meta) != nil || meta.StructuredMetadata["graylog_message_id"] != "n1" {
			t.Errorf("categorized value %s", v)
		}
		if _, ok := f.Streams[0].Stream["graylog_message_id"]; ok {
			t.Errorf("stream labels hold structured metadata: %v", f.Streams[0].Stream)
		}
		var dropped []string
		for _, d := range f.Dropped {
			dropped = append(dropped, d.Timestamp)
			if d.Labels["service_name"] != "web" {
				t.Errorf("dropped entry labels %v", d.Labels)
			}
		}
		want := []string{
			strconv.FormatInt(t0.Add(200*time.Millisecond).UnixNano(), 10),
			strconv.FormatInt(t0.Add(300*time.Millisecond).UnixNano(), 10),
		}
		if !reflect.DeepEqual(dropped, want) {
			t.Fatalf("dropped %q, want %q", dropped, want)
		}
		e.shutdown()
	})
}

func TestTailDelayFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Now()
		e := newTailEnv(t, tailEnvConfig{})
		c := e.open("alice", tailParams("query", `{service_name="web"}`, "delay_for", "2"), "")
		e.add(qtMsg(t0.Add(500*time.Millisecond), "d1", "delayed"))
		f, at, ok := c.next(t, 10*time.Second)
		// polls at 1s and 2s read up to -1s and 0s; the one at 3s reads up to 1s.
		if !ok || at != 3*time.Second {
			t.Fatalf("frame: ok %v at %v, want at 3s", ok, at)
		}
		if got, want := f.lines(t), []string{"delayed"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("lines %q, want %q", got, want)
		}
		e.shutdown()
	})
}

func TestTailClosesWhenTokenExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// a slow Graylog delays the upgrade, never the close.
		e := newTailEnv(t, tailEnvConfig{latency: 300 * time.Millisecond})
		c := e.open("alice", tailParams("query", `{service_name="web"}`), "")
		// qtEnv tokens expire five minutes after signing, just before the dial.
		status, at := c.closed()
		if status != websocket.StatusNormalClosure || at != 5*time.Minute {
			t.Fatalf("closed with %v at %v, want %v at 5m", status, at, websocket.StatusNormalClosure)
		}
		e.shutdown()
	})
}

func TestTailClientCloseEndsSocket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTailEnv(t, tailEnvConfig{})
		c := e.open("alice", tailParams("query", `{service_name="web"}`), "")
		synctest.Wait()
		if err := c.conn.Close(websocket.StatusNormalClosure, ""); err != nil {
			t.Fatal(err)
		}
		// without a shutdown, Wait returns only once the server side has ended.
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := e.tails.Wait(ctx); err != nil {
			t.Fatal(err)
		}
		e.stop()
	})
}

// TestTailScanLimit sends a burst larger than the scan limit, at distinct
// milliseconds and all in one millisecond: every row arrives exactly once,
// spread over polls, and rows already sent do not use up the next scan.
func TestTailScanLimit(t *testing.T) {
	for _, c := range []struct {
		name string
		step time.Duration
		cfg  tailEnvConfig
	}{
		// small pages and result window: every page ends in a tie search.
		{"distinct", time.Millisecond, tailEnvConfig{scanLimit: 2, pageSize: 2, tieWindow: 3}},
		{"one millisecond", 0, tailEnvConfig{scanLimit: 2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				t0 := time.Now()
				e := newTailEnv(t, c.cfg)
				tc := e.open("alice", tailParams("query", `{service_name="web"}`), "")
				var want []string
				var burst []qtMessage
				for i := range 5 {
					line := "burst " + strconv.Itoa(i)
					want = append(want, line)
					burst = append(burst, qtMsg(t0.Add(100*time.Millisecond+time.Duration(i)*c.step), "b"+strconv.Itoa(i), line))
				}
				e.add(burst...)
				var got []string
				for len(got) < len(want) {
					f, _, ok := tc.next(t, 10*time.Second)
					if !ok {
						t.Fatalf("got %q, want %q", got, want)
					}
					got = append(got, f.lines(t)...)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("got %q, want %q", got, want)
				}
				if f, _, ok := tc.next(t, 5*time.Second); ok {
					t.Fatalf("unexpected frame with lines %q", f.lines(t))
				}
				e.shutdown()
			})
		})
	}
}

// TestTailScanLimitCountsNewRows changes the rows of the cursor's millisecond
// between polls: one sent row disappears and three new ones appear, so the
// rows sent before must not lend their share of the scan to new rows.
func TestTailScanLimitCountsNewRows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		at := time.Now().Add(100 * time.Millisecond)
		e := newTailEnv(t, tailEnvConfig{scanLimit: 2})
		c := e.open("alice", tailParams("query", `{service_name="web"}`), "")
		e.add(qtMsg(at, "A", "A"), qtMsg(at, "B", "B"))
		want := [][]string{{"A", "B"}, {"C", "D"}, {"E", "F"}}
		for i, lines := range want {
			f, _, ok := c.next(t, 5*time.Second)
			if !ok {
				t.Fatalf("poll %d: no frame", i+1)
			}
			if got := f.lines(t); !reflect.DeepEqual(got, lines) {
				t.Fatalf("poll %d: lines %q, want %q", i+1, got, lines)
			}
			if i == 0 {
				e.update(func(rows []qtMessage) []qtMessage {
					rows = slices.DeleteFunc(rows, func(m qtMessage) bool { return m.fields["gl2_message_id"] == "A" })
					return append(rows, qtMsg(at, "C", "C"), qtMsg(at, "D", "D"), qtMsg(at, "E", "E"), qtMsg(at.Add(time.Millisecond), "F", "F"))
				})
			}
		}
		e.shutdown()
	})
}

// TestTailSaturatedMillisecondCloses fills the Graylog result window with one
// millisecond: the rows read are sent, then the socket closes with 1011.
func TestTailSaturatedMillisecondCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		at := time.Now().Add(100 * time.Millisecond)
		e := newTailEnv(t, tailEnvConfig{pageSize: 2, tieWindow: 3})
		c := e.open("alice", tailParams("query", `{service_name="web"}`), "")
		e.add(qtMsg(at, "s1", "s1"), qtMsg(at, "s2", "s2"), qtMsg(at, "s3", "s3"), qtMsg(at, "s4", "s4"))
		f, at1, ok := c.next(t, 5*time.Second)
		if !ok || at1 != time.Second {
			t.Fatalf("frame: ok %v at %v, want at 1s", ok, at1)
		}
		if got := f.lines(t); len(got) != 3 {
			t.Fatalf("lines %q, want the 3 rows of one result window", got)
		}
		status, closedAt := c.closed()
		var ce websocket.CloseError
		if status != websocket.StatusInternalError || closedAt != time.Second || !errors.As(c.err, &ce) ||
			ce.Reason != "tail lost rows: more than 3 messages share one millisecond" {
			t.Fatalf("closed with %v %q at %v", status, ce.Reason, closedAt)
		}
		e.shutdown()
	})
}

// TestTailBacklogIgnoresOlderSaturation fills the result window in a
// millisecond older than the one the backlog's entry limit ended in: none of
// its rows were asked for, so the socket stays open.
func TestTailBacklogIgnoresOlderSaturation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Now()
		older := t0.Add(-4 * time.Second)
		e := newTailEnv(t, tailEnvConfig{pageSize: 2, tieWindow: 3, messages: []qtMessage{
			qtMsg(older, "o1", "o1"), qtMsg(older, "o2", "o2"), qtMsg(older, "o3", "o3"), qtMsg(older, "o4", "o4"),
			qtMsg(t0.Add(-3*time.Second), "x", "x"),
		}})
		c := e.open("alice", tailParams("query", `{service_name="web"}`, "limit", "1"), "")
		c.expectLines(t, []string{"x"}, false)
		e.add(qtMsg(t0.Add(100*time.Millisecond), "y", "y"))
		c.expectLines(t, []string{"y"}, false)
		e.shutdown()
	})
}

// TestTailTokenExpiredWhilePlanning refuses the upgrade when the token expired
// while a slow Graylog answered the planning calls.
func TestTailTokenExpiredWhilePlanning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// session, streams and fields: six minutes, past the five-minute token.
		e := newTailEnv(t, tailEnvConfig{latency: 2 * time.Minute})
		_, resp, err := websocket.Dial(t.Context(), "ws://grayloki/loki/api/v1/tail?"+tailParams("query", `{service_name="web"}`).Encode(), &websocket.DialOptions{
			HTTPClient: e.client,
			HTTPHeader: e.header("alice", ""),
		})
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("dial: %v, %v; want status 401", resp, err)
		}
		e.shutdown()
	})
}

func TestTailGraylogErrorsClose(t *testing.T) {
	for _, c := range []struct {
		name   string
		path   string
		status int
		want   websocket.StatusCode
	}{
		{"unauthorized", "/api/streams", http.StatusUnauthorized, websocket.StatusPolicyViolation},
		{"upstream", "/api/search/messages", http.StatusInternalServerError, websocket.StatusInternalError},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newTailEnv(t, tailEnvConfig{})
				tc := e.open("alice", tailParams("query", `{service_name="web"}`), "")
				synctest.Wait()
				e.graylog.setFail(c.path, c.status, "")
				status, at := tc.closed()
				if status != c.want || at != time.Second {
					t.Fatalf("closed with %v at %v, want %v at 1s", status, at, c.want)
				}
				e.shutdown()
			})
		})
	}
}

func TestTailShutdownClosesGoingAway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTailEnv(t, tailEnvConfig{})
		c := e.open("alice", tailParams("query", `{service_name="web"}`), "")
		synctest.Wait()
		e.shutdown()
		if status, at := c.closed(); status != websocket.StatusGoingAway || at != 0 {
			t.Fatalf("closed with %v at %v, want %v at 0s", status, at, websocket.StatusGoingAway)
		}
		_, resp, err := websocket.Dial(t.Context(), "ws://grayloki/loki/api/v1/tail?"+tailParams("query", `{service_name="web"}`).Encode(), &websocket.DialOptions{
			HTTPClient: e.client,
			HTTPHeader: e.header("alice", ""),
		})
		if err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("dial after shutdown: %v, %v; want status 503", resp, err)
		}
	})
}

func TestTailRejectsBeforeUpgrade(t *testing.T) {
	for _, c := range []struct {
		name   string
		login  string
		params url.Values
		status int
		body   string
	}{
		{"no identity", "", tailParams("query", `{service_name="web"}`), http.StatusUnauthorized, "unauthorized"},
		{"metric query", "alice", tailParams("query", `count_over_time({service_name="web"}[1m])`), http.StatusBadRequest, "only log selector is supported"},
		{"parse error", "alice", tailParams("query", `{service_name="web"`), http.StatusBadRequest, "parse error"},
		{"delay", "alice", tailParams("query", `{service_name="web"}`, "delay_for", "6"), http.StatusBadRequest, "delay_for can't be greater than 5"},
		{"limit", "alice", tailParams("query", `{service_name="web"}`, "limit", "0"), http.StatusBadRequest, "limit must be a positive value"},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newTailEnv(t, tailEnvConfig{})
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://grayloki/loki/api/v1/tail?"+c.params.Encode(), nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header = e.header(c.login, "")
				resp, err := e.client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != c.status || !strings.Contains(string(body), c.body) {
					t.Fatalf("status %d body %q, want %d containing %q", resp.StatusCode, body, c.status, c.body)
				}
				if searches, _ := e.graylog.counts(); searches != 0 {
					t.Errorf("%d graylog searches before the upgrade", searches)
				}
				e.shutdown()
			})
		})
	}
}

// rowsReturned is the number of message rows the fake Graylog has answered.
func (e *tailEnv) rowsReturned() int {
	e.graylog.mu.Lock()
	defer e.graylog.mu.Unlock()
	return e.graylog.returned
}

// expectLines reads frames until the lines of want arrived, then checks that
// nothing else follows; sorted compares the lines without their order.
func (c *tailClient) expectLines(t *testing.T, want []string, sorted bool) {
	t.Helper()
	var got []string
	for len(got) < len(want) {
		f, _, ok := c.next(t, 10*time.Second)
		if !ok {
			t.Fatalf("got %q, want %q", got, want)
		}
		got = append(got, f.lines(t)...)
	}
	if sorted {
		slices.Sort(got)
		slices.Sort(want)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if f, _, ok := c.next(t, 5*time.Second); ok {
		t.Fatalf("unexpected frame with lines %q", f.lines(t))
	}
}

// TestTailSustainedVolume sends more rows over many polls than the scan limit
// keeps ids for, with a lateness window far wider than that: every row arrives
// once, the ids kept stay within the scan limit, and no poll reads more rows
// from Graylog than the scan limit and the ids kept, however many polls came
// before. It drives the session directly to see the ids.
func TestTailSustainedVolume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const scanLimit, perPoll = 6, 4
		e := newTailEnv(t, tailEnvConfig{scanLimit: scanLimit, pageSize: 3})
		req, err := parseTailRequest(tailParams("query", `{service_name="web"}`), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		s := &tailSession{api: e.tails.api, login: "alice", req: req, lateness: 30 * time.Second}
		model, plan, err := s.plan(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.backlog(t.Context(), model, plan); err != nil {
			t.Fatal(err)
		}
		var got, want []string
		for i := range 30 {
			var rows []qtMessage
			for j := range perPoll {
				line := "r" + strconv.Itoa(i) + "-" + strconv.Itoa(j)
				want = append(want, line)
				rows = append(rows, qtMsg(time.Now().Add(100*time.Millisecond+time.Duration(j)*time.Millisecond), line, line))
			}
			e.add(rows...)
			time.Sleep(time.Second)
			before := e.rowsReturned()
			frame, err := s.poll(t.Context())
			if err != nil {
				t.Fatalf("poll %d: %v", i, err)
			}
			payload, err := json.Marshal(frame)
			if err != nil {
				t.Fatal(err)
			}
			var f tailFrame
			if err := json.Unmarshal(payload, &f); err != nil {
				t.Fatal(err)
			}
			got = append(got, f.lines(t)...)
			if len(s.seen) > scanLimit {
				t.Fatalf("poll %d: %d ids kept, want at most %d", i, len(s.seen), scanLimit)
			}
			// the pager rereads the last millisecond of a page, so the bound is twice the budget.
			if read, bound := e.rowsReturned()-before, 2*(scanLimit+scanLimit); read > bound {
				t.Fatalf("poll %d read %d rows from Graylog, want at most %d", i, read, bound)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %d rows, want %d, in order", len(got), len(want))
		}
		e.shutdown()
	})
}

// TestTailLateRowAfterCap passes the cap: a row indexed late inside the
// milliseconds kept is still sent, one older than them is not searched for.
func TestTailLateRowAfterCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Now()
		e := newTailEnv(t, tailEnvConfig{scanLimit: 4, lateness: 30 * time.Second})
		c := e.open("alice", tailParams("query", `{service_name="web"}`), "")
		ms := time.Millisecond
		e.add(qtMsg(t0.Add(100*ms), "a1", "a1"), qtMsg(t0.Add(200*ms), "a2", "a2"), qtMsg(t0.Add(300*ms), "a3", "a3"), qtMsg(t0.Add(400*ms), "a4", "a4"))
		if f, _, ok := c.next(t, 5*time.Second); !ok || len(f.lines(t)) != 4 {
			t.Fatal("first poll: want 4 lines")
		}
		// four more rows leave eight ids, past the cap of four: the first four go.
		e.add(qtMsg(t0.Add(time.Second+100*ms), "b1", "b1"), qtMsg(t0.Add(time.Second+200*ms), "b2", "b2"), qtMsg(t0.Add(time.Second+300*ms), "b3", "b3"), qtMsg(t0.Add(time.Second+400*ms), "b4", "b4"))
		if f, _, ok := c.next(t, 5*time.Second); !ok || len(f.lines(t)) != 4 {
			t.Fatal("second poll: want 4 lines")
		}
		e.add(qtMsg(t0.Add(time.Second+250*ms), "late-kept", "late, inside the window"), qtMsg(t0.Add(350*ms), "late-lost", "late, before the window"))
		f, _, ok := c.next(t, 5*time.Second)
		if !ok {
			t.Fatal("third poll: no frame")
		}
		if got, want := f.lines(t), []string{"late, inside the window"}; !slices.Equal(got, want) {
			t.Fatalf("lines %q, want %q", got, want)
		}
		if f, _, ok := c.next(t, 5*time.Second); ok {
			t.Fatalf("unexpected frame with lines %q", f.lines(t))
		}
		e.shutdown()
	})
}

// TestTailMillisecondAboveCap puts more ids in one millisecond than the cap
// keeps, with Graylog reordering the ties on every search: the ids of that
// millisecond are all kept until the cursor leaves it, so no row is sent twice
// or lost over the polls it takes.
func TestTailMillisecondAboveCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		t0 := time.Now()
		e := newTailEnv(t, tailEnvConfig{scanLimit: 3, pageSize: 2, lateness: 30 * time.Second})
		e.graylog.mu.Lock()
		e.graylog.shuffle = true
		e.graylog.mu.Unlock()
		c := e.open("alice", tailParams("query", `{service_name="web"}`), "")
		var rows []qtMessage
		var want []string
		for i := range 11 {
			line := "row " + strconv.Itoa(i)
			want = append(want, line)
			at := t0.Add(100 * time.Millisecond)
			if i >= 8 {
				at = at.Add(time.Millisecond)
			}
			rows = append(rows, qtMsg(at, line, line))
		}
		e.add(rows...)
		c.expectLines(t, want, true)
		e.shutdown()
	})
}

// TestTailBacklogFloor ends the backlog at its entry limit inside the newest
// millisecond: the rows of that millisecond it did not send are never sent,
// older rows neither, and a row arriving in that millisecond afterwards is sent
// once. A residual that rejects rows changes nothing, and the scan does not
// read on through older rows it rejects.
func TestTailBacklogFloor(t *testing.T) {
	var rejected []string
	for i := range 20 {
		rejected = append(rejected, "drop o"+strconv.Itoa(i))
	}
	for _, c := range []struct {
		name  string
		query string
		at    []string // lines of the newest millisecond, in Graylog's order
		older []string
		sent  []string // lines the backlog may send
		late  string
	}{
		{"plain", `{service_name="web"}`, []string{"x1", "x2", "x3"}, []string{"o1", "o2"}, []string{"x1"}, "y"},
		{"residual", `{service_name="web"} |= "keep"`, []string{"drop a", "keep b", "drop c", "keep d"}, rejected, []string{"keep b"}, "keep y"},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				t0 := time.Now()
				var msgs []qtMessage
				for _, line := range c.at {
					msgs = append(msgs, qtMsg(t0.Add(-3*time.Second), line, line))
				}
				for i, line := range c.older {
					msgs = append(msgs, qtMsg(t0.Add(-4*time.Second-time.Duration(i)*time.Second), line, line))
				}
				e := newTailEnv(t, tailEnvConfig{messages: msgs, pageSize: 2, lateness: 30 * time.Second})
				tc := e.open("alice", tailParams("query", c.query, "limit", "1"), "")
				f, _, ok := tc.next(t, time.Second)
				if !ok || !slices.Equal(f.lines(t), c.sent) {
					t.Fatalf("backlog: ok %v lines %q, want %q", ok, f.lines(t), c.sent)
				}
				if read := e.rowsReturned(); read > 8 {
					t.Errorf("backlog read %d rows from Graylog, want the newest millisecond and one page past it", read)
				}
				e.add(qtMsg(t0.Add(-3*time.Second), c.late, c.late))
				tc.expectLines(t, []string{c.late}, false)
				e.shutdown()
			})
		})
	}
}

// TestTailNarrowed has Graylog search less than a poll asked for. A poll whose
// search starts after the instant already searched through lost the rows in
// between: what was read is sent, and the socket closes with 1011. A search
// that only starts later than the lateness window, as on an idle stream whose
// cursor is old, changes nothing.
func TestTailNarrowed(t *testing.T) {
	t.Run("gap", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			t0 := time.Now()
			e := newTailEnv(t, tailEnvConfig{narrow: 500 * time.Millisecond, lateness: 30 * time.Second})
			c := e.open("alice", tailParams("query", `{service_name="web"}`), "")
			e.add(qtMsg(t0.Add(700*time.Millisecond), "n", "inside the narrowed range"))
			f, _, ok := c.next(t, 5*time.Second)
			if !ok || !slices.Equal(f.lines(t), []string{"inside the narrowed range"}) {
				t.Fatalf("frame: ok %v lines %q", ok, f.lines(t))
			}
			status, _ := c.closed()
			var ce websocket.CloseError
			want := "tail lost rows: Graylog skipped " + t0.UTC().Format(time.RFC3339Nano) + " to " + t0.Add(500*time.Millisecond).UTC().Format(time.RFC3339Nano)
			if status != websocket.StatusInternalError || !errors.As(c.err, &ce) || ce.Reason != want {
				t.Fatalf("closed with %v %q, want %v %q", status, ce.Reason, websocket.StatusInternalError, want)
			}
			e.shutdown()
		})
	})
	t.Run("lateness only", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			t0 := time.Now()
			e := newTailEnv(t, tailEnvConfig{narrow: 5 * time.Second, lateness: 30 * time.Second})
			c := e.open("alice", tailParams("query", `{service_name="web"}`), "")
			// an idle stream: its cursor is the start, an hour old, and every poll spans it.
			if f, _, ok := c.next(t, 3500*time.Millisecond); ok {
				t.Fatalf("unexpected frame with lines %q", f.lines(t))
			}
			e.add(qtMsg(t0.Add(4*time.Second+100*time.Millisecond), "n1", "after idle"))
			c.expectLines(t, []string{"after idle"}, false)
			e.add(qtMsg(time.Now().Add(100*time.Millisecond), "n2", "next"))
			c.expectLines(t, []string{"next"}, false)
			select {
			case <-c.frames:
				t.Fatal("socket closed")
			default:
			}
			e.shutdown()
		})
	})
	t.Run("backlog at its limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			t0 := time.Now()
			e := newTailEnv(t, tailEnvConfig{narrow: 5 * time.Second, lateness: 30 * time.Second, messages: []qtMessage{qtMsg(t0.Add(-4500*time.Millisecond), "b", "backlog")}})
			c := e.open("alice", tailParams("query", `{service_name="web"}`, "limit", "1"), "")
			c.expectLines(t, []string{"backlog"}, false)
			// the polls now start after the backlog's row, but not after its scan.
			if f, _, ok := c.next(t, 3500*time.Millisecond); ok {
				t.Fatalf("unexpected frame with lines %q", f.lines(t))
			}
			e.add(qtMsg(time.Now().Add(100*time.Millisecond), "n", "next"))
			c.expectLines(t, []string{"next"}, false)
			e.shutdown()
		})
	})
	t.Run("backlog warns", func(t *testing.T) {
		for _, limit := range []string{"100", "1"} {
			synctest.Test(t, func(t *testing.T) {
				t0 := time.Now()
				e := newTailEnv(t, tailEnvConfig{narrow: 5 * time.Second, messages: []qtMessage{qtMsg(t0.Add(-2*time.Second), "b", "backlog")}})
				c := e.open("alice", tailParams("query", `{service_name="web"}`, "limit", limit), "")
				if f, _, ok := c.next(t, time.Second); !ok || !slices.Equal(f.lines(t), []string{"backlog"}) {
					t.Fatalf("limit %s: backlog frame ok %v lines %q", limit, ok, f.lines(t))
				}
				warned := strings.Contains(e.logs.String(), "tail backlog narrowed by graylog")
				if want := limit == "100"; warned != want || (warned && !strings.Contains(e.logs.String(), "login=alice")) {
					t.Errorf("limit %s: warned %v, want %v; log %s", limit, warned, want, e.logs)
				}
				e.shutdown()
			})
		}
	})
}

// TestTailCapSeen keeps the newest whole milliseconds that fit, the cursor's
// whatever its size, and raises the floor to the oldest one kept.
func TestTailCapSeen(t *testing.T) {
	at := time.Unix(1000, 0)
	for _, c := range []struct {
		name      string
		scanLimit int
		perMs     []int // ids in consecutive milliseconds from at
		floor     time.Time
		kept      int
		wantFloor time.Time
	}{
		{"under the cap", 6, []int{2, 2, 2}, at, 6, at},
		{"older milliseconds go whole", 3, []int{2, 2, 2}, at, 2, at.Add(2 * time.Millisecond)},
		{"the floor is past the newest forgotten millisecond", 3, []int{2, 0, 0, 0, 2}, at, 2, at.Add(time.Millisecond)},
		{"millisecond straddling the cap goes whole", 4, []int{1, 3, 2}, at, 2, at.Add(2 * time.Millisecond)},
		{"cursor millisecond above the cap stays whole", 3, []int{2, 5}, at, 5, at.Add(time.Millisecond)},
		{"late rows before a large cursor millisecond stay readable", 3, []int{2, 0, 0, 5}, at, 5, at.Add(time.Millisecond)},
		{"a cursor millisecond alone forgets nothing", 3, []int{5}, at.Add(-time.Second), 5, at.Add(-time.Second)},
		{"the floor only rises", 3, []int{2, 2, 2}, at.Add(time.Hour), 2, at.Add(time.Hour)},
		{"no scan limit caps at the result window", 0, []int{3, 3, 3, 3}, at, 9, at.Add(time.Millisecond)},
	} {
		t.Run(c.name, func(t *testing.T) {
			api := &queryAPI{}
			api.limits.ScanLimit, api.tieWindow = c.scanLimit, 10
			if c.scanLimit == 0 {
				api.tieWindow = 9
			}
			s := &tailSession{api: api, seen: map[string]time.Time{}, floor: c.floor}
			for i, n := range c.perMs {
				s.cursor = at.Add(time.Duration(i) * time.Millisecond)
				for j := range n {
					s.seen[strconv.Itoa(i)+"-"+strconv.Itoa(j)] = s.cursor
				}
			}
			s.capSeen()
			if len(s.seen) != c.kept || !s.floor.Equal(c.wantFloor) {
				t.Fatalf("kept %d ids with floor %v, want %d and %v", len(s.seen), s.floor, c.kept, c.wantFloor)
			}
		})
	}
}
