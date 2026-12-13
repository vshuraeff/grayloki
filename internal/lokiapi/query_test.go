package lokiapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	mathrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/identity"
	"grayloki/internal/translate"
)

// qtT0 is a whole minute, so 10s steps align on it.
var qtT0 = time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)

const qtSecret = "test-workload-secret"

type qtMessage struct {
	ts     time.Time
	stream string // stream id
	fields map[string]any
}

// qtGraylog is a Graylog stand-in serving sessions, streams, fields, message
// search with sort, paging and time bounds, and a canned aggregate.
type qtGraylog struct {
	t        *testing.T
	messages []qtMessage
	readable map[string][]string // login -> stream ids

	mu         sync.Mutex
	searches   []graylog.MessagesRequest
	aggregates []graylog.AggregateRequest
	shuffle    bool              // rotate rows of equal timestamp differently on every search
	narrow     time.Duration     // when set, every search covers at most this much before its end
	returned   int               // message rows answered over all searches
	fail       map[string]int    // path -> forced status
	failBody   map[string]string // path -> body of the forced status
}

var qtStreamTitles = map[string]string{"s-app": "app", "s-audit": "audit", "s-app-twin": "app"}

func (g *qtGraylog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	status, forced := g.fail[r.URL.Path]
	shuffle := g.shuffle
	body := g.failBody[r.URL.Path]
	g.mu.Unlock()
	if forced {
		w.WriteHeader(status)
		io.WriteString(w, body)
		return
	}
	login := r.Header.Get("Remote-User")
	if r.URL.Path == "/api/system/sessions" {
		qtWriteJSON(g.t, w, map[string]any{"session_id": "session-" + login, "is_valid": true})
		return
	}
	user, pass, ok := r.BasicAuth()
	if !ok || pass != "session" || !strings.HasPrefix(user, "session-") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	login = strings.TrimPrefix(user, "session-")
	switch r.URL.Path {
	case "/api/streams":
		var streams []graylog.Stream
		for _, id := range g.readable[login] {
			streams = append(streams, graylog.Stream{ID: id, Title: qtStreamTitles[id]})
		}
		qtWriteJSON(g.t, w, map[string]any{"streams": streams})
	case "/api/views/fields":
		qtWriteJSON(g.t, w, []graylog.FieldType{
			{Name: "facility", Type: graylog.FieldTypeInfo{Type: "string", Properties: []string{"enumerable"}}},
			{Name: "service", Type: graylog.FieldTypeInfo{Type: "string", Properties: []string{"enumerable"}}},
			{Name: "seed_id", Type: graylog.FieldTypeInfo{Type: "string", Properties: []string{"enumerable"}}},
		})
	case "/api/search/messages":
		var req graylog.MessagesRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			g.t.Errorf("decode search: %v", err)
		}
		g.mu.Lock()
		g.searches = append(g.searches, req)
		rotate := 0
		if shuffle {
			rotate = len(g.searches)
		}
		// graylog floors both bounds to the millisecond, searches [from, to)
		// and echoes the floored bounds as its effective timerange.
		req.Timerange = graylog.Timerange{From: req.Timerange.From.Truncate(time.Millisecond), To: req.Timerange.To.Truncate(time.Millisecond)}
		if g.narrow > 0 && req.Timerange.To.Sub(req.Timerange.From) > g.narrow {
			req.Timerange.From = req.Timerange.To.Add(-g.narrow)
		}
		g.mu.Unlock()
		g.search(w, login, req, rotate)
	case "/api/search/aggregate":
		var req graylog.AggregateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			g.t.Errorf("decode aggregate: %v", err)
		}
		g.mu.Lock()
		g.aggregates = append(g.aggregates, req)
		g.mu.Unlock()
		qtWriteJSON(g.t, w, g.count(login, req))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// search answers a message search; a positive rotate reorders each run of
// equal timestamps, as Graylog keeps no stable order among ties.
func (g *qtGraylog) search(w http.ResponseWriter, login string, req graylog.MessagesRequest, rotate int) {
	for _, id := range req.Streams {
		if !slices.Contains(g.readable[login], id) {
			w.WriteHeader(http.StatusForbidden)
			qtWriteJSON(g.t, w, map[string]string{"type": "MissingStreamPermission", "message": "denied"})
			return
		}
	}
	var hits []qtMessage
	for _, m := range g.messages {
		if !slices.Contains(g.readable[login], m.stream) || (len(req.Streams) > 0 && !slices.Contains(req.Streams, m.stream)) {
			continue
		}
		if m.ts.Before(req.Timerange.From) || !m.ts.Before(req.Timerange.To) {
			continue
		}
		hits = append(hits, m)
	}
	slices.SortStableFunc(hits, func(a, b qtMessage) int {
		if req.SortOrder == "desc" {
			return b.ts.Compare(a.ts)
		}
		return a.ts.Compare(b.ts)
	})
	for i := 0; rotate > 0 && i < len(hits); {
		j := i
		for j < len(hits) && hits[j].ts.Equal(hits[i].ts) {
			j++
		}
		run := hits[i:j]
		k := rotate % len(run)
		slices.Reverse(run[:k])
		slices.Reverse(run[k:])
		slices.Reverse(run)
		i = j
	}
	hits = hits[min(req.From, len(hits)):]
	hits = hits[:min(req.Size, len(hits))]
	g.mu.Lock()
	g.returned += len(hits)
	g.mu.Unlock()
	resp := graylog.TabularResponse{Datarows: [][]any{}, Metadata: graylog.Metadata{EffectiveTimerange: req.Timerange}}
	for _, field := range req.Fields {
		resp.Schema = append(resp.Schema, graylog.Column{ColumnType: "field", Field: field, Name: field})
	}
	for _, m := range hits {
		row := make([]any, len(req.Fields))
		for i, field := range req.Fields {
			switch field {
			case "timestamp":
				row[i] = m.ts.UTC().Format("2006-01-02T15:04:05.000Z")
			case "streams":
				row[i] = []string{qtStreamTitles[m.stream]}
			default:
				row[i] = m.fields[field]
			}
		}
		resp.Datarows = append(resp.Datarows, row)
	}
	qtWriteJSON(g.t, w, resp)
}

var qtStamps = regexp.MustCompile(`"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})"`)

// count answers an aggregate the way Graylog does: buckets are [from, to), a
// missing field groups as "(Empty Value)", and the only query it evaluates is
// a list of timestamps.
func (g *qtGraylog) count(login string, req graylog.AggregateRequest) graylog.TabularResponse {
	resp := graylog.TabularResponse{Datarows: [][]any{}, Metadata: graylog.Metadata{EffectiveTimerange: req.Timerange}}
	if g.narrow > 0 && req.Timerange.To.Sub(req.Timerange.From) > g.narrow {
		resp.Metadata.EffectiveTimerange.From = req.Timerange.To.Add(-g.narrow)
	}
	for _, group := range req.GroupBy {
		resp.Schema = append(resp.Schema, graylog.Column{ColumnType: "grouping", Field: group.Field, Name: "grouping: " + group.Field})
	}
	for _, metric := range req.Metrics {
		resp.Schema = append(resp.Schema, graylog.Column{ColumnType: "metric", Function: metric.Function, Field: metric.Field, Name: "metric: " + metric.Function + "(" + metric.Field + ")"})
	}
	listed := map[string]bool{}
	for _, match := range qtStamps.FindAllStringSubmatch(req.Query, -1) {
		listed[match[1]] = true
	}
	rows := map[string][]any{}
	for _, m := range g.messages {
		if !slices.Contains(g.readable[login], m.stream) || m.ts.Before(req.Timerange.From) || !m.ts.Before(req.Timerange.To) ||
			(len(listed) > 0 && !listed[m.ts.UTC().Format("2006-01-02 15:04:05.000")]) {
			continue
		}
		var row []any
		for _, group := range req.GroupBy {
			value := m.fields[group.Field]
			switch {
			case group.Field == "timestamp":
				unit, err := metadataDuration(group.Timeunit)
				if err != nil {
					g.t.Errorf("timeunit %q", group.Timeunit)
				}
				ms := m.ts.UnixMilli()
				value = time.UnixMilli(ms - ms%unit.Milliseconds()).UTC().Format("2006-01-02T15:04:05.000Z")
			case group.Field == "streams":
				value = qtStreamTitles[m.stream]
			case value == nil:
				value = "(Empty Value)"
			}
			row = append(row, fmt.Sprint(value))
		}
		key := fmt.Sprint(row)
		if rows[key] == nil {
			for range req.Metrics {
				row = append(row, 0)
			}
			rows[key] = row
		}
		for i, metric := range req.Metrics {
			cell := &rows[key][len(req.GroupBy)+i]
			switch {
			case metric.Function == "sum":
				*cell = (*cell).(int) + m.fields[metric.Field].(int)
			case metric.Field == "" || m.fields[metric.Field] != nil:
				*cell = (*cell).(int) + 1
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(rows)) {
		resp.Datarows = append(resp.Datarows, rows[key])
	}
	return resp
}

func qtWriteJSON(t *testing.T, w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encode: %v", err)
	}
}

func (g *qtGraylog) setFail(path string, status int, body string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.fail[path] = status
	g.failBody[path] = body
}

func (g *qtGraylog) counts() (searches, aggregates int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.searches), len(g.aggregates)
}

// qtMsg builds a web message in the app stream.
func qtMsg(ts time.Time, id, line string) qtMessage {
	return qtMessage{ts: ts, stream: "s-app", fields: map[string]any{
		"message": line, "source": "web-1", "service": "web", "facility": "app", "level": 6,
		"gl2_message_id": id, "seed_id": id, "gl2_accounted_message_size": len(line),
	}}
}

// qtEnv is a server with real identity middleware, a JWKS endpoint and a fake Graylog.
type qtEnv struct {
	t       *testing.T
	graylog *qtGraylog
	handler http.Handler
	key     *ecdsa.PrivateKey
}

// newQTEnv serves the query routes; opts adjust the api, such as its search sizes.
func newQTEnv(t *testing.T, messages []qtMessage, limits translate.Limits, opts ...func(*queryAPI)) *qtEnv {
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
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		qtWriteJSON(t, w, map[string]any{"keys": []map[string]string{{
			"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
			"x": b64.EncodeToString(pub[1:33]), "y": b64.EncodeToString(pub[33:]),
		}}})
	}))
	t.Cleanup(jwks.Close)
	gl := &qtGraylog{
		t: t, messages: messages,
		readable: map[string][]string{"alice": {"s-app"}, "bob": {"s-app", "s-audit"}},
		fail:     map[string]int{}, failBody: map[string]string{},
	}
	glServer := httptest.NewServer(gl)
	t.Cleanup(glServer.Close)
	verifier, err := identity.New(identity.Config{
		WorkloadHeader: "X-Grayloki-Workload",
		WorkloadSecret: []byte(qtSecret),
		JWKSURL:        jwks.URL + "/api/signing-keys/keys",
		Issuer:         "http://localhost:3000/",
		Audience:       "org:1",
		AllowedAuth:    []string{"oauth_generic_oauth"},
		Now:            time.Now,
		Client:         jwks.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	api := newQueryAPI(graylog.NewClient(glServer.URL, "Remote-User", glServer.Client()), QueryOptions{
		Model:  translate.Model{ServiceField: "service", LabelFields: []string{"facility"}},
		Limits: limits,
		Now:    func() time.Time { return qtT0.Add(time.Hour) },
	})
	for _, opt := range opts {
		opt(api)
	}
	mux := http.NewServeMux()
	api.register(mux)
	return &qtEnv{t: t, graylog: gl, handler: verifier.Middleware(mux), key: key}
}

func (e *qtEnv) token(login string) string {
	e.t.Helper()
	b64 := base64.RawURLEncoding
	seg := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			e.t.Fatal(err)
		}
		return b64.EncodeToString(raw)
	}
	now := time.Now()
	input := seg(map[string]any{"alg": "ES256", "kid": "k1", "typ": "jwt"}) + "." + seg(map[string]any{
		"aud": "org:1", "authenticatedBy": "oauth_generic_oauth", "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"iss": "http://localhost:3000/", "sub": "user:2", "type": "user", "username": login,
	})
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, e.key, sum[:])
	if err != nil {
		e.t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig)
}

// get sends an authenticated GET as login; an empty login sends no identity.
func (e *qtEnv) get(login, path string, params url.Values, header http.Header) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), http.MethodGet, path+"?"+params.Encode(), nil)
	for name, values := range header {
		req.Header[name] = values
	}
	if login != "" {
		req.Header.Set("X-Grayloki-Workload", qtSecret)
		req.Header.Set("X-Grafana-Id", e.token(login))
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

type qtStreams struct {
	Status   string   `json:"status"`
	Warnings []string `json:"warnings"`
	Data     struct {
		ResultType    string   `json:"resultType"`
		EncodingFlags []string `json:"encodingFlags"`
		Result        []struct {
			Stream map[string]string `json:"stream"`
			Metric map[string]string `json:"metric"`
			Values [][]any           `json:"values"`
			Value  []any             `json:"value"`
		} `json:"result"`
	} `json:"data"`
}

func decodeQT(t *testing.T, rec *httptest.ResponseRecorder) qtStreams {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out qtStreams
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", rec.Body, err)
	}
	return out
}

func qtRange(query string, from, to time.Time, extra ...string) url.Values {
	v := url.Values{"query": {query}, "start": {qtNanos(from)}, "end": {qtNanos(to)}}
	for i := 0; i+1 < len(extra); i += 2 {
		v.Set(extra[i], extra[i+1])
	}
	return v
}

func qtNanos(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

func TestQueryRoutesRequireIdentity(t *testing.T) {
	env := newQTEnv(t, nil, translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	for _, path := range []string{"/loki/api/v1/query", "/loki/api/v1/query_range", "/loki/api/v1/status/buildinfo"} {
		rec := env.get("", path, url.Values{"query": {"vector(1)"}}, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without identity: status %d, want 401", path, rec.Code)
		}
	}
	if searches, _ := env.graylog.counts(); searches != 0 {
		t.Errorf("graylog searched %d times for rejected requests", searches)
	}
}

func TestBuildInfo(t *testing.T) {
	env := newQTEnv(t, nil, translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	rec := env.get("alice", "/loki/api/v1/status/buildinfo", nil, nil)
	var info struct{ Version string }
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil || rec.Code != http.StatusOK || info.Version != "3.7.0" {
		t.Fatalf("buildinfo: status %d, body %s", rec.Code, rec.Body)
	}
}

// the grafana datasource health check.
func TestInstantVectorLiteral(t *testing.T) {
	env := newQTEnv(t, nil, translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	at := qtT0.Unix()
	rec := env.get("alice", "/loki/api/v1/query", url.Values{"query": {"vector(1)+vector(1)"}, "time": {strconv.FormatInt(at, 10)}}, nil)
	got := decodeQT(t, rec)
	if got.Data.ResultType != "vector" || len(got.Data.Result) != 1 ||
		!reflect.DeepEqual(got.Data.Result[0].Value, []any{float64(at), "2"}) {
		t.Fatalf("vector(1)+vector(1): %s", rec.Body)
	}
	if searches, _ := env.graylog.counts(); searches != 0 {
		t.Errorf("a literal query searched graylog %d times", searches)
	}
}

func qtLogFixture() []qtMessage {
	var msgs []qtMessage
	for i := range 5 {
		msgs = append(msgs, qtMsg(qtT0.Add(time.Duration(i)*time.Second), "m"+strconv.Itoa(i), "line "+strconv.Itoa(i)))
	}
	audit := qtMsg(qtT0.Add(1500*time.Millisecond), "audit-1", "AUDIT secret")
	audit.stream = "s-audit"
	audit.fields["facility"] = "audit"
	return append(msgs, audit)
}

func qtLines(t *testing.T, got qtStreams) []string {
	t.Helper()
	var lines []string
	for _, s := range got.Data.Result {
		for _, v := range s.Values {
			lines = append(lines, v[1].(string))
		}
	}
	return lines
}

func TestLogsQuery(t *testing.T) {
	env := newQTEnv(t, qtLogFixture(), translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	from, to := qtT0, qtT0.Add(time.Minute)

	t.Run("forward limit", func(t *testing.T) {
		got := decodeQT(t, env.get("bob", "/loki/api/v1/query_range", qtRange(`{service_name="web"}`, from, to, "limit", "3", "direction", "forward"), nil))
		if lines := qtLines(t, got); !slices.Equal(lines, []string{"line 0", "line 1", "AUDIT secret"}) {
			t.Fatalf("lines %q", lines)
		}
	})
	t.Run("backward default and alice scope", func(t *testing.T) {
		got := decodeQT(t, env.get("alice", "/loki/api/v1/query_range", qtRange(`{service_name="web"}`, from, to), nil))
		if lines := qtLines(t, got); !slices.Equal(lines, []string{"line 4", "line 3", "line 2", "line 1", "line 0"}) {
			t.Fatalf("lines %q", lines)
		}
	})
	t.Run("end is exclusive", func(t *testing.T) {
		got := decodeQT(t, env.get("alice", "/loki/api/v1/query_range", qtRange(`{service_name="web"}`, from.Add(time.Second), from.Add(3*time.Second)), nil))
		if lines := qtLines(t, got); !slices.Equal(lines, []string{"line 2", "line 1"}) {
			t.Fatalf("lines %q", lines)
		}
	})
	t.Run("categorized labels", func(t *testing.T) {
		header := http.Header{"X-Loki-Response-Encoding-Flags": {"categorize-labels"}}
		rec := env.get("alice", "/loki/api/v1/query_range", qtRange(`{service_name="web"}`, from, to, "limit", "1"), header)
		// grafana reads encodingFlags before it parses result.
		if body := rec.Body.String(); strings.Index(body, `"encodingFlags"`) > strings.Index(body, `"result"`) {
			t.Errorf("encodingFlags follows result: %s", body)
		}
		got := decodeQT(t, rec)
		if !slices.Equal(got.Data.EncodingFlags, []string{"categorize-labels"}) || len(got.Data.Result) != 1 {
			t.Fatalf("response %+v", got.Data)
		}
		stream := got.Data.Result[0].Stream
		want := map[string]string{"service_name": "web", "host": "web-1", "level": "info", "facility": "app"}
		if !reflect.DeepEqual(stream, want) {
			t.Errorf("stream labels %v, want %v", stream, want)
		}
		meta := got.Data.Result[0].Values[0][2].(map[string]any)["structuredMetadata"].(map[string]any)
		if meta["detected_level"] != "info" || meta["seed_id"] != "m4" {
			t.Errorf("structured metadata %v", meta)
		}
	})
	t.Run("flattened labels", func(t *testing.T) {
		got := decodeQT(t, env.get("alice", "/loki/api/v1/query_range", qtRange(`{service_name="web"}`, from, to, "limit", "1"), nil))
		if s := got.Data.Result[0].Stream; s["detected_level"] != "info" || s["seed_id"] != "m4" {
			t.Errorf("flattened stream %v", s)
		}
	})
	t.Run("unreadable stream is empty", func(t *testing.T) {
		before, _ := env.graylog.counts()
		got := decodeQT(t, env.get("alice", "/loki/api/v1/query_range", qtRange(`{graylog_stream="audit"}`, from, to), nil))
		after, _ := env.graylog.counts()
		if len(got.Data.Result) != 0 || after != before {
			t.Fatalf("alice audit: %d streams, %d searches", len(got.Data.Result), after-before)
		}
	})
}

func qtTieFixture() []qtMessage {
	var msgs []qtMessage
	stamps := []time.Duration{0, time.Second, time.Second, time.Second, time.Second, 2 * time.Second, 3 * time.Second}
	for i, d := range stamps {
		msgs = append(msgs, qtMsg(qtT0.Add(d), "m"+strconv.Itoa(i), "line "+strconv.Itoa(i)))
	}
	return msgs
}

func qtSizes(page, tie int) func(*queryAPI) {
	return func(a *queryAPI) { a.pageSize, a.tieWindow = page, tie }
}

// graylog reorders rows of equal timestamp on every search; paging must still
// read each row once.
func TestLogsPagingAcrossTies(t *testing.T) {
	for _, forward := range []bool{true, false} {
		env := newQTEnv(t, qtTieFixture(), translate.Limits{ScanLimit: 100, MaxBuckets: 1000}, qtSizes(2, 100))
		env.graylog.mu.Lock()
		env.graylog.shuffle = true
		env.graylog.mu.Unlock()
		direction := "backward"
		if forward {
			direction = "forward"
		}
		got := decodeQT(t, env.get("alice", "/loki/api/v1/query_range", qtRange(`{service_name="web"}`, qtT0, qtT0.Add(time.Minute), "direction", direction), nil))
		lines := qtLines(t, got)
		slices.Sort(lines)
		if !slices.Equal(lines, []string{"line 0", "line 1", "line 2", "line 3", "line 4", "line 5", "line 6"}) {
			t.Errorf("%s: lines %q", direction, lines)
		}
		if searches, _ := env.graylog.counts(); searches < 4 {
			t.Errorf("%s: %d searches for 7 rows in pages of 2", direction, searches)
		}
	}
}

// graylog searched less than the requested range: the log query returns the
// rows it read and a warning naming the range that was searched.
func TestLogsNarrowedTimerange(t *testing.T) {
	msgs := []qtMessage{qtMsg(qtT0.Add(10*time.Second), "a", "early"), qtMsg(qtT0.Add(40*time.Second), "b", "late")}
	env := newQTEnv(t, msgs, translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	env.graylog.narrow = 30 * time.Second
	got := decodeQT(t, env.get("alice", "/loki/api/v1/query_range", qtRange(`{service_name="web"}`, qtT0, qtT0.Add(time.Minute)), nil))
	if lines := qtLines(t, got); !slices.Equal(lines, []string{"late"}) {
		t.Errorf("lines %q, want the rows graylog searched", lines)
	}
	want := "Graylog searched 2026-12-10T11:00:30Z to 2026-12-10T11:01:00Z instead of the requested 2026-12-10T11:00:00Z to 2026-12-10T11:01:00Z"
	if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], want) {
		t.Fatalf("warnings %q, want one containing %q", got.Warnings, want)
	}
}

// a backward scan over several pages, each shortened by graylog: the warning
// is the first shortened search as graylog answered it, whatever later pages
// covered, so it does not contradict the entries the first page returned.
func TestLogsNarrowedPagesWarnOnce(t *testing.T) {
	var msgs []qtMessage
	for i := 1; i < 20; i++ {
		msgs = append(msgs, qtMsg(qtT0.Add(time.Duration(i)*5*time.Second), "m"+strconv.Itoa(i), "line "+strconv.Itoa(i)))
	}
	env := newQTEnv(t, msgs, translate.Limits{ScanLimit: 100, MaxBuckets: 1000}, qtSizes(2, 100))
	env.graylog.narrow = 30 * time.Second
	got := decodeQT(t, env.get("alice", "/loki/api/v1/query_range", qtRange(`{service_name="web"}`, qtT0, qtT0.Add(100*time.Second), "limit", "1000"), nil))
	lines := qtLines(t, got)
	if len(lines) == 0 || lines[0] != "line 19" {
		t.Fatalf("lines %q, want the newest row first", lines)
	}
	if searches, _ := env.graylog.counts(); searches < 4 {
		t.Fatalf("%d searches, want several pages", searches)
	}
	want := "Graylog searched 2026-12-10T11:01:10Z to 2026-12-10T11:01:40Z instead of the requested 2026-12-10T11:00:00Z to 2026-12-10T11:01:40Z; entries outside it may be missing"
	if !slices.Equal(got.Warnings, []string{want}) {
		t.Fatalf("warnings %q, want %q", got.Warnings, want)
	}
}

func TestLogsScanLimitWarning(t *testing.T) {
	env := newQTEnv(t, qtLogFixture(), translate.Limits{ScanLimit: 3, MaxBuckets: 1000})
	got := decodeQT(t, env.get("alice", "/loki/api/v1/query_range", qtRange(`{service_name="web"} |= "no such line"`, qtT0, qtT0.Add(time.Minute)), nil))
	if len(got.Data.Result) != 0 || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "GRAYLOKI_SCAN_LIMIT") {
		t.Fatalf("result %d streams, warnings %q", len(got.Data.Result), got.Warnings)
	}
}

func TestQueryErrors(t *testing.T) {
	from, to := qtT0, qtT0.Add(time.Minute)
	for _, c := range []struct {
		name     string
		path     string
		params   url.Values
		fail     string
		status   int
		failBody string
		code     int
		body     string
	}{
		{name: "parse error", path: "query_range", params: qtRange("{", from, to), code: 400, body: "parse error at line 1, col 2"},
		{name: "unsupported stage", path: "query_range", params: qtRange(`{service_name="web"} | pattern "<x>"`, from, to), code: 400},
		{name: "instant log query", path: "query", params: url.Values{"query": {`{service_name="web"}`}}, code: 400, body: "log queries are not supported as an instant query type"},
		{name: "limit above max", path: "query_range", params: qtRange(`{service_name="web"}`, from, to, "limit", "6000"), code: 400, body: "max entries limit per query exceeded, limit > max_entries_limit_per_query (6000 > 5000)"},
		{name: "zero step", path: "query_range", params: qtRange(`count_over_time({service_name="web"}[1m])`, from, to, "step", "0"), code: 400, body: "zero or negative query resolution step"},
		{name: "end before start", path: "query_range", params: qtRange(`{service_name="web"}`, to, from), code: 400, body: "end timestamp must not be before"},
		{name: "graylog refuses the user", path: "query_range", params: qtRange(`{service_name="web"}`, from, to), fail: "/api/system/sessions", status: 200, failBody: `{"is_valid":false}`, code: 401, body: "unauthorized"},
		{name: "graylog fails", path: "query_range", params: qtRange(`{service_name="web"}`, from, to), fail: "/api/search/messages", status: 500, failBody: `{"message":"secret upstream detail"}`, code: 502, body: "upstream request failed"},
		{name: "forbidden stream is empty", path: "query_range", params: qtRange(`{service_name="web"}`, from, to), fail: "/api/search/messages", status: 403, failBody: `{"type":"MissingStreamPermission"}`, code: 200, body: `"result":[]`},
		{name: "forbidden stream in metric is empty", path: "query_range", params: qtRange(`count_over_time({service_name="web"}[1m])`, from, to), fail: "/api/search/messages", status: 403, failBody: `{"type":"MissingStreamPermission"}`, code: 200, body: `"result":[]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := newQTEnv(t, qtLogFixture(), translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
			if c.fail != "" {
				env.graylog.setFail(c.fail, c.status, c.failBody)
			}
			rec := env.get("alice", "/loki/api/v1/"+c.path, c.params, nil)
			if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.body) {
				t.Fatalf("status %d body %q, want %d containing %q", rec.Code, rec.Body, c.code, c.body)
			}
			if strings.Contains(rec.Body.String(), "secret upstream detail") {
				t.Fatal("an upstream body reached the client")
			}
		})
	}
}

// matrixOf maps each series, keyed by its labels in JSON, to its samples.
func qtMatrix(t *testing.T, got qtStreams) map[string][][]any {
	t.Helper()
	if got.Data.ResultType != "matrix" {
		t.Fatalf("result type %q", got.Data.ResultType)
	}
	out := map[string][][]any{}
	for _, s := range got.Data.Result {
		key, err := json.Marshal(s.Metric)
		if err != nil {
			t.Fatal(err)
		}
		out[string(key)] = s.Values
	}
	return out
}

func TestMetricRowsMatchWindowEdges(t *testing.T) {
	msgs := []qtMessage{
		qtMsg(qtT0.Add(10*time.Second), "a", "edge of the 10s window"),
		qtMsg(qtT0.Add(10*time.Second+time.Millisecond), "b", "first of the 20s window"),
		qtMsg(qtT0.Add(20*time.Second), "c", "edge of the 20s window"),
		qtMsg(qtT0.Add(30*time.Second), "d", ""),
	}
	env := newQTEnv(t, msgs, translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	s := func(at time.Duration, v string) []any { return []any{float64(qtT0.Add(at).Unix()), v} }

	// start 3s past the grid is aligned down to the step, as in loki.
	got := qtMatrix(t, decodeQT(t, env.get("alice", "/loki/api/v1/query_range",
		qtRange(`sum by (service_name) (count_over_time({service_name="web"}[10s]))`, qtT0.Add(3*time.Second), qtT0.Add(30*time.Second), "step", "10"), nil)))
	want := map[string][][]any{`{"service_name":"web"}`: {s(10*time.Second, "1"), s(20*time.Second, "2"), s(30*time.Second, "1")}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("count_over_time: got %v, want %v", got, want)
	}

	got = qtMatrix(t, decodeQT(t, env.get("alice", "/loki/api/v1/query_range",
		qtRange(`sum(bytes_over_time({service_name="web"}[10s]))`, qtT0, qtT0.Add(30*time.Second), "step", "10s"), nil)))
	want = map[string][][]any{`{}`: {s(10*time.Second, "22"), s(20*time.Second, "45"), s(30*time.Second, "0")}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("bytes_over_time with a zero-byte entry: got %v, want %v", got, want)
	}

	got = qtMatrix(t, decodeQT(t, env.get("alice", "/loki/api/v1/query_range",
		qtRange(`count_over_time({service_name="web"}[10s])`, qtT0, qtT0.Add(10*time.Second), "step", "10s"), nil)))
	if len(got) != 1 {
		t.Fatalf("one entry in range should be one series: %v", got)
	}
	for key := range got {
		for _, label := range []string{"detected_level", "seed_id", "graylog_message_id", "facility"} {
			if !strings.Contains(key, label) {
				t.Errorf("series %s lacks %s: loki keeps structured metadata in metric labels", key, label)
			}
		}
	}
	if searches, aggregates := env.graylog.counts(); searches != 1 || aggregates == 0 {
		t.Errorf("searches %d, aggregates %d: only the ungrouped query needs rows", searches, aggregates)
	}
}

// a line filter that no line fails forces the row path, so both paths have
// to agree on any grid, also when rows sit on the window bounds.
func TestMetricAggregateEqualsRows(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(1, 2))
	var msgs []qtMessage
	for i := range 400 {
		at := time.Duration(random.IntN(120)) * time.Second
		if i%3 > 0 {
			at += time.Duration(random.IntN(1000)) * time.Millisecond
		}
		msg := qtMsg(qtT0.Add(at), "m"+strconv.Itoa(i), strings.Repeat("x", random.IntN(5)))
		msg.fields["level"] = random.IntN(9)
		msg.fields["facility"] = []any{"app", "db", nil, "-"}[random.IntN(4)]
		if random.IntN(3) == 0 {
			msg.stream = "s-audit"
		}
		msgs = append(msgs, msg)
	}
	env := newQTEnv(t, msgs, translate.Limits{ScanLimit: 1000, MaxBuckets: 5000})
	for _, by := range []string{"level", "facility", "graylog_stream", "facility, level, detected_level, service_name, host"} {
		for _, fn := range []string{"count_over_time", "bytes_over_time", "rate"} {
			for _, grid := range []struct{ window, step, offset string }{
				{"10s", "10", ""}, {"30s", "10", ""}, {"10s", "30", ""}, {"7s", "3", ""}, {"30s", "10", " offset 4s"}, {"60s", "60", ""},
			} {
				query := fmt.Sprintf("sum by (%s) (%s({service_name=\"web\"} %%s [%s]%s))", by, fn, grid.window, grid.offset)
				run := func(filter string) map[string][][]any {
					return qtMatrix(t, decodeQT(t, env.get("bob", "/loki/api/v1/query_range",
						qtRange(fmt.Sprintf(query, filter), qtT0.Add(-time.Minute), qtT0.Add(3*time.Minute), "step", grid.step), nil)))
				}
				before, _ := env.graylog.counts()
				counted := run("")
				kept := "| json | logfmt | drop __error__"
				if fn != "bytes_over_time" {
					kept = "| decolorize " + kept
				}
				if by == "level" && !reflect.DeepEqual(run(kept), counted) {
					t.Fatalf("%s: a pipeline that keeps every row changed the result", query)
				}
				if after, _ := env.graylog.counts(); after != before {
					t.Fatalf("%s read rows", query)
				}
				if rows := run(`!= "never"`); len(rows) == 0 || !reflect.DeepEqual(counted, rows) {
					t.Fatalf("%s step %s:\naggregate %v\nrows      %v", query, grid.step, counted, rows)
				}
			}
		}
	}
}

func TestMetricPipelineError(t *testing.T) {
	env := newQTEnv(t, qtLogFixture(), translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	from, to := qtT0, qtT0.Add(time.Minute)
	rec := env.get("alice", "/loki/api/v1/query_range", qtRange(`count_over_time({service_name="web"} | json [1m])`, from, to, "step", "60"), nil)
	if rec.Code != http.StatusBadRequest || !strings.HasPrefix(rec.Body.String(), "pipeline error: 'JSONParserErr' for series: '{__error__=\"JSONParserErr\"") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	rec = env.get("alice", "/loki/api/v1/query_range", qtRange(`count_over_time({service_name="web"} | json | __error__="" [1m])`, from, to, "step", "60"), nil)
	if got := decodeQT(t, rec); len(got.Data.Result) != 0 {
		t.Fatalf("errors filtered out should leave nothing: %s", rec.Body)
	}
}

func TestMetricScanLimit(t *testing.T) {
	env := newQTEnv(t, qtLogFixture(), translate.Limits{ScanLimit: 3, MaxBuckets: 1000})
	rec := env.get("alice", "/loki/api/v1/query_range", qtRange(`count_over_time({service_name="web"}[1m])`, qtT0, qtT0.Add(time.Minute), "step", "60"), nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "GRAYLOKI_SCAN_LIMIT=3") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
}

// the copies of one message share its id and its millisecond; they must not use
// up the read of that millisecond.
func TestMetricScanLimitOverCopies(t *testing.T) {
	var msgs []qtMessage
	for _, id := range []string{"m1", "m1", "m2", "m2", "m3", "m3", "m4", "m4"} {
		msgs = append(msgs, qtMsg(qtT0.Add(time.Second), id, id))
	}
	for limit, want := range map[int]int{3: http.StatusBadRequest, 4: http.StatusOK} {
		env := newQTEnv(t, msgs, translate.Limits{ScanLimit: limit, MaxBuckets: 1000})
		rec := env.get("alice", "/loki/api/v1/query_range", qtRange(`count_over_time({service_name="web"}[1m])`, qtT0, qtT0.Add(time.Minute), "step", "60"), nil)
		if rec.Code != want || (want == http.StatusOK && !strings.Contains(rec.Body.String(), `"seed_id":"m4"`)) {
			t.Errorf("limit %d: status %d body %s", limit, rec.Code, rec.Body)
		}
	}
}

// graylog cannot count streams that share a title, so the rows answer, and the
// limit holds for them too.
func TestMetricScanLimitAfterAggregate(t *testing.T) {
	env := newQTEnv(t, qtLogFixture(), translate.Limits{ScanLimit: 3, MaxBuckets: 1000})
	env.graylog.readable["alice"] = []string{"s-app", "s-app-twin"}
	rec := env.get("alice", "/loki/api/v1/query_range", qtRange(`sum by (graylog_stream) (count_over_time({service_name="web"}[1m]))`, qtT0, qtT0.Add(time.Minute), "step", "60"), nil)
	if _, aggregates := env.graylog.counts(); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "GRAYLOKI_SCAN_LIMIT=3") || aggregates == 0 {
		t.Fatalf("status %d body %s after %d aggregates", rec.Code, rec.Body, aggregates)
	}
}

// an instant query reads one total per group, whatever its time.
func TestMetricInstantTotals(t *testing.T) {
	msgs := []qtMessage{
		qtMsg(qtT0.Add(19*time.Second+500*time.Millisecond), "left", "outside"),
		qtMsg(qtT0.Add(20*time.Second), "a", "12345"), qtMsg(qtT0.Add(29*time.Second), "b", ""), qtMsg(qtT0.Add(29*time.Second+500*time.Millisecond), "c", "123"),
	}
	msgs[2].fields["facility"] = nil
	env := newQTEnv(t, msgs, translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	for op, want := range map[string]map[string]any{"count_over_time": {"app": "2", "": "1"}, "bytes_over_time": {"app": "8", "": "0"}} {
		rec := env.get("alice", "/loki/api/v1/query", url.Values{
			"query": {`sum by (facility) (` + op + `({service_name="web"}[10s]))`},
			"time":  {qtNanos(qtT0.Add(29*time.Second + 500*time.Millisecond))},
		}, nil)
		values := map[string]any{}
		for _, s := range decodeQT(t, rec).Data.Result {
			values[s.Metric["facility"]] = s.Value[1]
		}
		if !reflect.DeepEqual(values, want) {
			t.Errorf("%s by facility %v, want %v", op, values, want)
		}
	}
	if searches, aggregates := env.graylog.counts(); searches != 0 || aggregates != 4 {
		t.Fatalf("searches %d, aggregates %d, want 0 and 4", searches, aggregates)
	}
	want := []graylog.Grouping{{Field: "facility", Limit: 1001}}
	if got := env.graylog.aggregates[1].GroupBy; !reflect.DeepEqual(got, want) {
		t.Errorf("group_by %+v, want %+v", got, want)
	}
}

// the end of a range query goes up to the step, so the newest rows are counted.
func TestMetricRangeEndRoundsUp(t *testing.T) {
	msgs := []qtMessage{qtMsg(qtT0.Add(5*time.Second), "a", "x"), qtMsg(qtT0.Add(12*time.Second), "b", "x")}
	env := newQTEnv(t, msgs, translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	s := func(at time.Duration, v string) []any { return []any{float64(qtT0.Add(at).Unix()), v} }
	for end, want := range map[time.Duration][][]any{
		10 * time.Second:                  {s(10*time.Second, "1")},
		10*time.Second + time.Microsecond: {s(10*time.Second, "1"), s(20*time.Second, "1")},
		12 * time.Second:                  {s(10*time.Second, "1"), s(20*time.Second, "1")},
	} {
		got := qtMatrix(t, decodeQT(t, env.get("alice", "/loki/api/v1/query_range",
			qtRange(`sum(count_over_time({service_name="web"}[10s]))`, qtT0, qtT0.Add(end), "step", "10"), nil)))
		if !reflect.DeepEqual(got, map[string][][]any{"{}": want}) {
			t.Errorf("end %s: %v, want %v", end, got, want)
		}
	}
}

// loki counts the bytes of the line that the pipeline leaves.
func TestMetricBytesOfRewrittenLine(t *testing.T) {
	msg := qtMsg(qtT0.Add(5*time.Second), "a", "a long line")
	env := newQTEnv(t, []qtMessage{msg}, translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	for pipeline, want := range map[string]string{"": "11", `| line_format "abc" | drop __error__`: "3"} {
		rec := env.get("alice", "/loki/api/v1/query", url.Values{
			"query": {`sum(bytes_over_time({service_name="web"} ` + pipeline + ` [10s]))`}, "time": {qtNanos(qtT0.Add(10 * time.Second))},
		}, nil)
		if got := decodeQT(t, rec); len(got.Data.Result) != 1 || got.Data.Result[0].Value[1] != want {
			t.Errorf("%q: %+v, want %s", pipeline, got.Data.Result, want)
		}
	}
}

// the series limit applies to the answer, not to the series a function reduces.
func TestMetricSeriesLimit(t *testing.T) {
	var msgs []qtMessage
	for i := range queryMaxSeries + 1 {
		msgs = append(msgs, qtMsg(qtT0.Add(time.Duration(i+1)*10*time.Millisecond), "m"+strconv.Itoa(i), "line"))
	}
	env := newQTEnv(t, msgs, translate.Limits{ScanLimit: 1000, MaxBuckets: 1000})
	each := `count_over_time({service_name="web"}[1m])`
	params := url.Values{"query": {"count(" + each + ")"}, "time": {qtNanos(qtT0.Add(time.Minute))}}
	if got := decodeQT(t, env.get("alice", "/loki/api/v1/query", params, nil)); len(got.Data.Result) != 1 || got.Data.Result[0].Value[1] != "501" {
		t.Errorf("count over %d series: %+v", len(msgs), got.Data.Result)
	}
	params.Set("query", each)
	if rec := env.get("alice", "/loki/api/v1/query", params, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "maximum of series (500)") {
		t.Errorf("%d series: status %d body %s", len(msgs), rec.Code, rec.Body)
	}
	// logs drilldown draws the series that fit instead of an empty panel.
	drilldown := http.Header{"X-Query-Tags": {"Source=grafana-lokiexplore-app"}}
	for path, params := range map[string]url.Values{
		"query":       params,
		"query_range": qtRange(each, qtT0, qtT0.Add(time.Minute), "step", "60"),
	} {
		got := decodeQT(t, env.get("alice", "/loki/api/v1/"+path, params, drilldown))
		if len(got.Data.Result) != queryMaxSeries || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "partial results") {
			t.Errorf("%s from drilldown: %d series, warnings %q", path, len(got.Data.Result), got.Warnings)
		}
	}
	params.Set("query", "count("+each+")")
	if got := decodeQT(t, env.get("alice", "/loki/api/v1/query", params, drilldown)); len(got.Data.Result) != 1 || len(got.Warnings) != 0 {
		t.Errorf("count from drilldown: %d series, warnings %q", len(got.Data.Result), got.Warnings)
	}
}

func TestFromLogsDrilldown(t *testing.T) {
	for tags, want := range map[string]bool{
		"Source=grafana-lokiexplore-app":           true,
		"Feature=x,source=Grafana-LokiExplore-App": true,
		"Source=grafana-explore":                   false,
		"Feature=grafana-lokiexplore-app":          false,
		"":                                         false,
	} {
		if got := fromLogsDrilldown(tags); got != want {
			t.Errorf("%q: %v, want %v", tags, got, want)
		}
	}
}

// a range with sub-millisecond bounds, which graylog floors to the
// millisecond: the scan reads exactly the rows of the requested range and
// does not report the floored effective timerange as a narrowing.
func TestScanSubMillisecondBounds(t *testing.T) {
	msgs := []qtMessage{
		qtMsg(qtT0, "before", "before"),
		qtMsg(qtT0.Add(time.Second), "a", "a"),
		qtMsg(qtT0.Add(time.Second), "b", "b"),
		qtMsg(qtT0.Add(2*time.Second), "last", "last"),
	}
	var api *queryAPI
	env := newQTEnv(t, msgs, translate.Limits{ScanLimit: 100, MaxBuckets: 1000}, qtSizes(1, 100), func(a *queryAPI) { api = a })
	model, err := api.userModel(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	search := graylog.MessagesRequest{Query: "*", Timerange: graylog.Timerange{
		From: qtT0.Add(400 * time.Microsecond),
		To:   qtT0.Add(2*time.Second + 107628*time.Nanosecond), // the lab shape: a sub-millisecond end just past "last"
	}}
	for _, forward := range []bool{true, false} {
		var lines []string
		scan, err := api.scanMessages(t.Context(), "alice", model, search, forward, &queryBudget{}, func(e *translate.Entry) (bool, error) {
			lines = append(lines, e.Line)
			return true, nil
		})
		if err != nil || scan != (queryScan{}) {
			t.Fatalf("forward %v: scan %+v, err %v", forward, scan, err)
		}
		slices.Sort(lines)
		if !slices.Equal(lines, []string{"a", "b", "last"}) {
			t.Errorf("forward %v: lines %q, want the rows of the requested range", forward, lines)
		}
	}
	env.graylog.mu.Lock()
	defer env.graylog.mu.Unlock()
	for _, sent := range env.graylog.searches {
		if sent.Timerange.From.Nanosecond()%int(time.Millisecond) != 0 || sent.Timerange.To.Nanosecond()%int(time.Millisecond) != 0 {
			t.Errorf("search bounds %v not on the millisecond", sent.Timerange)
		}
	}
}

func TestGraylogNarrowed(t *testing.T) {
	ms := time.Millisecond
	requested := graylog.Timerange{From: qtT0, To: qtT0.Add(time.Minute)}
	for _, tt := range []struct {
		name      string
		effective graylog.Timerange
		want      bool
	}{
		{"exact", requested, false},
		{"no end", graylog.Timerange{From: qtT0}, false},
		{"wider", graylog.Timerange{From: qtT0.Add(-ms), To: requested.To.Add(ms)}, false},
		{"end one millisecond short", graylog.Timerange{From: qtT0, To: requested.To.Add(-ms)}, true},
		{"start one millisecond late", graylog.Timerange{From: qtT0.Add(ms), To: requested.To}, true},
	} {
		if got := graylogNarrowed(requested, tt.effective); got != tt.want {
			t.Errorf("%s: narrowed %v, want %v", tt.name, got, tt.want)
		}
	}
}

// a metric over a range graylog did not search in full fails, on the row path
// and on the aggregate path, instead of undercounting or reporting absence.
func TestMetricNarrowedTimerange(t *testing.T) {
	env := newQTEnv(t, qtLogFixture(), translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	env.graylog.narrow = 30 * time.Second
	for _, query := range []string{`count_over_time({service_name="web"}[1m])`, `absent_over_time({service_name="web"}[1m])`} {
		rec := env.get("alice", "/loki/api/v1/query_range", qtRange(query, qtT0, qtT0.Add(time.Minute), "step", "60"), nil)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Graylog searched") || !strings.Contains(rec.Body.String(), "instead of the requested") {
			t.Errorf("%s: status %d body %s", query, rec.Code, rec.Body)
		}
	}

	if _, aggregates := env.graylog.counts(); aggregates == 0 {
		t.Error("absent_over_time did not use the aggregate path")
	}
}

// a busy window is not absent: absent_over_time over more distinct messages
// than the series limit answers an empty vector, not a series-limit error.
func TestMetricAbsentOverManyMessages(t *testing.T) {
	var msgs []qtMessage
	for i := range queryMaxSeries + 1 {
		msgs = append(msgs, qtMsg(qtT0.Add(time.Duration(i+1)*10*time.Millisecond), "m"+strconv.Itoa(i), "line"))
	}
	env := newQTEnv(t, msgs, translate.Limits{ScanLimit: 1000, MaxBuckets: 1000})
	rec := env.get("alice", "/loki/api/v1/query", url.Values{
		"query": {`absent_over_time({service_name="web"}[1m])`},
		"time":  {qtNanos(qtT0.Add(time.Minute))},
	}, nil)
	if got := decodeQT(t, rec); got.Data.ResultType != "vector" || len(got.Data.Result) != 0 {
		t.Fatalf("absent over %d messages: %s", len(msgs), rec.Body)
	}
}

// one millisecond holds more rows than one search returns.
func TestOversizedTie(t *testing.T) {
	env := newQTEnv(t, qtTieFixture(), translate.Limits{ScanLimit: 100, MaxBuckets: 1000}, qtSizes(2, 3))
	got := decodeQT(t, env.get("alice", "/loki/api/v1/query_range", qtRange(`{service_name="web"}`, qtT0, qtT0.Add(time.Minute), "direction", "forward"), nil))
	if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "share one millisecond") {
		t.Errorf("log query warnings %q", got.Warnings)
	}
	rec := env.get("alice", "/loki/api/v1/query_range", qtRange(`count_over_time({service_name="web"}[1m])`, qtT0, qtT0.Add(time.Minute), "step", "60"), nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Graylog result window") {
		t.Errorf("metric over an oversized tie: status %d body %s", rec.Code, rec.Body)
	}
}

// GRAYLOKI_SCAN_LIMIT counts rows across every range aggregation of a query.
func TestMetricScanBudgetIsPerQuery(t *testing.T) {
	env := newQTEnv(t, qtLogFixture(), translate.Limits{ScanLimit: 5, MaxBuckets: 1000})
	one := `count_over_time({service_name="web"}[1m])`
	if rec := env.get("alice", "/loki/api/v1/query_range", qtRange(one, qtT0, qtT0.Add(time.Minute), "step", "60"), nil); rec.Code != http.StatusOK {
		t.Fatalf("one leaf of 5 rows: status %d body %s", rec.Code, rec.Body)
	}
	rec := env.get("alice", "/loki/api/v1/query_range", qtRange(one+" + "+one, qtT0, qtT0.Add(time.Minute), "step", "60"), nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "GRAYLOKI_SCAN_LIMIT=5") {
		t.Fatalf("two leaves of 5 rows: status %d body %s", rec.Code, rec.Body)
	}
}

// with step above range, a row between windows never reaches the pipeline, so
// its parser error does not fail the query (loki answers an empty matrix).
func TestMetricRowsBetweenWindows(t *testing.T) {
	query := `count_over_time({service_name="web"} | json [5s])`
	between := []qtMessage{qtMsg(qtT0.Add(10*time.Second), "a", "not json")}
	env := newQTEnv(t, between, translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	got := decodeQT(t, env.get("alice", "/loki/api/v1/query_range", qtRange(query, qtT0, qtT0.Add(20*time.Second), "step", "20"), nil))
	if got.Data.ResultType != "matrix" || len(got.Data.Result) != 0 {
		t.Fatalf("row between windows: %+v", got.Data)
	}
	inside := append(between, qtMsg(qtT0.Add(18*time.Second), "b", "not json either"))
	env = newQTEnv(t, inside, translate.Limits{ScanLimit: 100, MaxBuckets: 1000})
	rec := env.get("alice", "/loki/api/v1/query_range", qtRange(query, qtT0, qtT0.Add(20*time.Second), "step", "20"), nil)
	if rec.Code != http.StatusBadRequest || !strings.HasPrefix(rec.Body.String(), "pipeline error: 'JSONParserErr'") || !strings.Contains(rec.Body.String(), `seed_id="b"`) {
		t.Fatalf("row inside a window: status %d body %s", rec.Code, rec.Body)
	}
}
