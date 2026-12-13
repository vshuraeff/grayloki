package lokiapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/identity"
	"grayloki/internal/lokiapi/wire"
	"grayloki/internal/translate"
)

type metadataFixture struct {
	base        time.Time
	err         error // answers every search and aggregate
	searches    int
	copies      int
	auditValue  string
	mixedSource bool
	aggregates  []graylog.AggregateRequest
	shuffle     bool          // reorder rows of equal timestamp differently on every search
	narrow      time.Duration // when set, every search covers at most this much before its end
}

func (f *metadataFixture) Streams(_ context.Context, login string) ([]graylog.Stream, error) {
	visible := []graylog.Stream{{ID: "app-id", Title: "app"}}
	if login == "bob" {
		visible = append(visible, graylog.Stream{ID: "audit-id", Title: "audit"})
	}
	return visible, nil
}

func (f *metadataFixture) Fields(_ context.Context, login string) ([]graylog.FieldType, error) {
	fields := []graylog.FieldType{
		metadataFixtureKeyword("facility"), metadataFixtureKeyword("service"),
		{Name: "source", Type: graylog.FieldTypeInfo{Type: "string", Properties: []string{"enumerable", "full-text-search"}}},
	}
	if login == "bob" {
		fields = append(fields, metadataFixtureKeyword("audit_detail"))
	}
	return fields, nil
}

func metadataFixtureKeyword(name string) graylog.FieldType {
	return graylog.FieldType{Name: name, Type: graylog.FieldTypeInfo{Type: "string", Properties: []string{"enumerable"}}}
}

// searched is the part of a requested range Graylog covers under narrow.
func (f *metadataFixture) searched(timerange graylog.Timerange) graylog.Timerange {
	if f.narrow > 0 && timerange.To.Sub(timerange.From) > f.narrow {
		timerange.From = timerange.To.Add(-f.narrow)
	}
	return timerange
}

func (f *metadataFixture) Search(_ context.Context, login string, req graylog.MessagesRequest) (graylog.TabularResponse, error) {
	f.searches++
	if req.From+req.Size > 10000 {
		return graylog.TabularResponse{}, fmt.Errorf("result window exceeded")
	}
	if f.err != nil {
		return graylog.TabularResponse{}, f.err
	}
	timerange := f.searched(req.Timerange)
	response := f.documents(login, req.Streams, req.Query)
	response.Metadata.EffectiveTimerange = timerange
	type row struct {
		at    time.Time
		cells []any
	}
	var rows []row
	for _, doc := range response.Datarows {
		at, err := time.Parse(time.RFC3339Nano, doc[0].(string))
		if err != nil {
			return graylog.TabularResponse{}, err
		}
		if at.Before(timerange.From) || !at.Before(timerange.To) {
			continue
		}
		// copies of a document share its timestamp.
		for i := range max(1, f.copies) {
			cells := slices.Clone(doc)
			cells[7] = fmt.Sprintf("%s-%d", doc[7], i)
			rows = append(rows, row{at, cells})
		}
	}
	slices.SortStableFunc(rows, func(a, b row) int {
		if req.SortOrder == "asc" {
			return a.at.Compare(b.at)
		}
		return b.at.Compare(a.at)
	})
	for i := 0; f.shuffle && i < len(rows); {
		j := i
		for j < len(rows) && rows[j].at.Equal(rows[i].at) {
			j++
		}
		run := rows[i:j]
		k := f.searches % len(run)
		slices.Reverse(run[:k])
		slices.Reverse(run[k:])
		slices.Reverse(run)
		i = j
	}
	response.Datarows = nil
	for _, r := range rows[min(req.From, len(rows)):min(req.From+req.Size, len(rows))] {
		response.Datarows = append(response.Datarows, r.cells)
	}
	return response, nil
}

func (f *metadataFixture) documents(login string, streams []string, query string) graylog.TabularResponse {
	response := graylog.TabularResponse{Schema: []graylog.Column{
		{Field: "timestamp"}, {Field: "message"}, {Field: "source"}, {Field: "service"},
		{Field: "level"}, {Field: "facility"}, {Field: "streams"}, {Field: "gl2_message_id"},
		{Field: "gl2_accounted_message_size"}, {Field: "audit_detail"},
	}}
	if strings.Contains(query, `service:"never-matches"`) {
		return response
	}
	stamp := func(n int) string { return f.base.Add(time.Duration(n) * time.Second).Format(time.RFC3339Nano) }
	if len(streams) == 0 || slices.Contains(streams, "app-id") {
		titles := []any{"", "app"}
		if login == "bob" {
			titles = []any{"audit", "app"}
		}
		newerSource, olderSource := "db-1", "db-1"
		if f.mixedSource {
			newerSource, olderSource = "DC01", "dc01"
		}
		response.Datarows = append(response.Datarows,
			[]any{stamp(40), `{"state":"running","size":"4KB"}`, newerSource, "db", 5, "app", []any{"app"}, "id-2", 60, nil},
			[]any{stamp(10), "state=ready size=1KB", olderSource, "db", 6, "app", titles, "id-1", 40, nil})
	}
	if login == "bob" && (len(streams) == 0 || slices.Contains(streams, "audit-id")) {
		value := f.auditValue
		if value == "" {
			value = "audit-only"
		}
		response.Datarows = append(response.Datarows,
			[]any{stamp(5), "state=audit-only", "db-1", "db", 3, "audit", []any{"audit"}, "id-3", 25, value})
	}
	return response
}

func (f *metadataFixture) Aggregate(_ context.Context, login string, req graylog.AggregateRequest) (graylog.TabularResponse, error) {
	f.aggregates = append(f.aggregates, req)
	if f.err != nil {
		return graylog.TabularResponse{}, f.err
	}
	docs := f.documents(login, req.Streams, req.Query)
	var response graylog.TabularResponse
	response.Metadata.EffectiveTimerange = f.searched(req.Timerange)
	for _, group := range req.GroupBy {
		response.Schema = append(response.Schema, graylog.Column{Field: group.Field})
	}
	for _, metric := range req.Metrics {
		response.Schema = append(response.Schema, graylog.Column{Name: fmt.Sprintf("metric: %s(%s)", metric.Function, metric.Field)})
	}
	type bucket struct {
		groups []any
		counts []uint64
	}
	buckets := make(map[string]bucket)
	copies := uint64(max(1, f.copies))
	rows := docs.Datarows
	if i := slices.IndexFunc(docs.Schema, func(c graylog.Column) bool { return c.Field == "streams" }); slices.ContainsFunc(req.GroupBy, func(g graylog.Grouping) bool { return g.Field == "streams" }) {
		// a list counts once for each element.
		rows = nil
		for _, doc := range docs.Datarows {
			for _, title := range doc[i].([]any) {
				row := slices.Clone(doc)
				row[i] = title
				rows = append(rows, row)
			}
		}
	}
	for _, row := range rows {
		groups := make([]any, 0, len(req.GroupBy))
		for _, group := range req.GroupBy {
			value, _ := docs.Value(row, group.Field)
			if value == nil {
				value = "(Empty Value)"
			} else if group.Field == "source" {
				value = strings.ToLower(value.(string))
			}
			if group.Timeunit != "" {
				step, err := metadataDuration(group.Timeunit)
				if err != nil {
					return graylog.TabularResponse{}, err
				}
				stamp, err := time.Parse(time.RFC3339Nano, value.(string))
				if err != nil {
					return graylog.TabularResponse{}, err
				}
				value = stamp.Truncate(step).Format(time.RFC3339Nano)
			}
			groups = append(groups, fmt.Sprint(value))
		}
		key := fmt.Sprint(groups)
		b, exists := buckets[key]
		if !exists {
			b = bucket{groups: groups, counts: make([]uint64, len(req.Metrics))}
		}
		for i, metric := range req.Metrics {
			value, _ := docs.Value(row, metric.Field)
			switch metric.Function {
			case "count":
				if metric.Field == "" || value != nil {
					b.counts[i] += copies
				}
			case "sum":
				b.counts[i] += copies * uint64(value.(int))
			}
		}
		buckets[key] = b
	}
	for _, key := range slices.Sorted(maps.Keys(buckets)) {
		b := buckets[key]
		row := b.groups
		for _, n := range b.counts {
			row = append(row, json.Number(fmt.Sprint(n)))
		}
		response.Datarows = append(response.Datarows, row)
	}
	return response, nil
}

func TestMetadataScopesEveryEndpoint(t *testing.T) {
	fixture := &metadataFixture{base: time.Unix(1800000000, 0)}
	get := metadataHTTP(t, fixture, "service", 500, 100)
	for _, tt := range []struct {
		path string
		test func(t *testing.T, alice, bob string)
	}{
		{"labels", func(t *testing.T, a, b string) {
			for _, body := range []string{a, b} {
				labels := metadataDecode[wire.LabelResponse](t, body)
				if !slices.Contains(labels.Data, "service_name") || !slices.Contains(labels.Data, "graylog_stream") ||
					slices.Contains(labels.Data, "audit_detail") {
					t.Fatalf("wrong label names: %s", body)
				}
			}
		}},
		{"label/graylog_stream/values", metadataLabelValues},
		{"label/facility/values", metadataLabelValues},
		{"series", func(t *testing.T, a, b string) {
			alice := metadataDecode[wire.DataResponse[[]wire.Labels]](t, a)
			bob := metadataDecode[wire.DataResponse[[]wire.Labels]](t, b)
			if len(alice.Data) != 1 || alice.Data[0]["facility"] != "app" || len(bob.Data) != 2 {
				t.Fatalf("wrong series: %s / %s", a, b)
			}
		}},
		{"index/stats", func(t *testing.T, a, b string) {
			alice := metadataDecode[wire.IndexStatsResponse](t, a)
			bob := metadataDecode[wire.IndexStatsResponse](t, b)
			if alice != (wire.IndexStatsResponse{Streams: 1, Bytes: 100, Entries: 2}) ||
				bob != (wire.IndexStatsResponse{Streams: 2, Bytes: 125, Entries: 3}) {
				t.Fatalf("wrong index stats: %s / %s", a, b)
			}
		}},
		{"index/volume", func(t *testing.T, a, b string) {
			metadataHas(t, a, `"metric":{"service_name":"db"},"value":[1800000060,"100"]`)
			metadataHas(t, b, `"metric":{"service_name":"db"},"value":[1800000060,"125"]`)
		}},
		{"index/volume_range", func(t *testing.T, a, b string) {
			metadataHas(t, a, `"resultType":"matrix"`, `[1800000029.999,"40"]`, `[1800000060,"60"]`)
			metadataHas(t, b, `"resultType":"matrix"`, `[1800000029.999,"65"]`, `[1800000060,"60"]`)
		}},
		{"detected_labels", func(t *testing.T, a, b string) {
			metadataHas(t, a, `"label":"facility","cardinality":1`)
			metadataHas(t, b, `"label":"facility","cardinality":2`)
		}},
		{"detected_fields", func(t *testing.T, a, b string) {
			metadataHas(t, a, `"label":"state","type":"string","cardinality":2,"parsers":["json","logfmt"]`, `"label":"size","type":"string"`)
			metadataHas(t, b, `"label":"audit_detail","type":"string","cardinality":1,"parsers":null`)
		}},
		{"detected_field/state/values", func(t *testing.T, a, b string) {
			if got := metadataDecode[wire.DetectedFieldsResponse](t, a).Values; !slices.Equal(got, []string{"ready", "running"}) {
				t.Fatalf("alice sees %q", got)
			}
			if got := metadataDecode[wire.DetectedFieldsResponse](t, b).Values; !slices.Equal(got, []string{"audit-only", "ready", "running"}) {
				t.Fatalf("bob sees %q", got)
			}
		}},
	} {
		t.Run(tt.path, func(t *testing.T) {
			params := metadataFixtureParams(fixture.base)
			if tt.path != "label/graylog_stream/values" {
				params.Set("query", `{service_name="db"}`)
			}
			if tt.path == "series" {
				params.Add("match[]", `{graylog_stream="app"}`)
				params.Add("match[]", `{graylog_stream="audit"}`)
			}
			params.Set("step", "30s")
			a := get("alice", tt.path, params, http.StatusOK)
			b := get("bob", tt.path, params, http.StatusOK)
			if strings.Contains(a, "audit-only") || strings.Contains(a, `"audit"`) {
				t.Fatalf("alice sees restricted data: %s", a)
			}
			tt.test(t, a, b)
		})
	}
}

func TestMetadataLimitsAndEmptyResponses(t *testing.T) {
	fixture := &metadataFixture{base: time.Unix(1800000000, 0)}
	get := metadataHTTP(t, fixture, "service", 2, 3)
	p := metadataFixtureParams(fixture.base)
	get("", "labels", p, http.StatusUnauthorized)
	if fixture.searches != 0 {
		t.Fatal("anonymous discovery reached Graylog")
	}
	get("alice", "index/stats", p, http.StatusBadRequest)
	p.Set("query", `{graylog_stream="audit"}`)
	for _, tt := range []struct{ path, want string }{
		{"labels", `{"status":"success"}`},
		{"series", `{"status":"success","data":[]}`},
		{"index/stats", `{"streams":0,"chunks":0,"bytes":0,"entries":0}`},
		{"detected_labels", "{}"}, {"detected_fields", "{}"}, {"detected_field/state/values", "{}"},
	} {
		if got := strings.TrimSpace(get("alice", tt.path, p, http.StatusOK)); got != tt.want {
			t.Fatalf("empty %s = %s, want %s", tt.path, got, tt.want)
		}
	}
	p.Set("step", "1m")
	metadataHas(t, get("alice", "index/volume_range", p, http.StatusOK), `"resultType":"vector","result":[]`)
	p.Set("query", `{service_name="db"}`)
	p.Set("step", "1ms")
	metadataHas(t, get("alice", "index/volume_range", p, http.StatusBadRequest), "GRAYLOKI_MAX_BUCKETS=3")
	metadataHas(t, get("alice", "index/stats", p, http.StatusOK), `"entries":2`)
	metadataHas(t, get("bob", "index/stats", p, http.StatusOK), `"entries":3`)
	p.Set("query", `{service_name=~"d."}`)
	metadataHas(t, get("bob", "index/stats", p, http.StatusBadRequest), "index/stats exceeds GRAYLOKI_SCAN_LIMIT=2")
	p.Set("query", `{service_name="db"}`)
	fixture.err = graylog.ErrForbidden
	metadataHas(t, get("alice", "label/facility/values", p, http.StatusOK), `{"status":"success"}`)
	metadataHas(t, get("alice", "index/stats", p, http.StatusOK), `"entries":0`)
	// a browser that leaves the page cancels its requests.
	fixture.err = &url.Error{Op: "Post", URL: "http://graylog", Err: context.Canceled}
	get("alice", "detected_labels", p, 499)
	get("alice", "index/stats", p, 499)
	fixture.err = nil
	p.Set("line_limit", "1")
	p.Set("limit", "10")
	if got := metadataDecode[wire.DetectedFieldsResponse](t, get("alice", "detected_field/state/values", p, http.StatusOK)); !slices.Equal(got.Values, []string{"running"}) || got.Limit != 10 {
		t.Fatalf("incorrect field sampling: %+v", got)
	}
	p.Set("aggregateBy", "labels")
	p.Set("targetLabels", "facility")
	metadataHas(t, get("alice", "index/volume", p, http.StatusOK), `"metric":{"facility":""},"value":[1800000060,"100"]`)
}

func TestMetadataAboveSearchWindow(t *testing.T) {
	fixture := &metadataFixture{base: time.Unix(1800000000, 0), copies: 6000}
	get := metadataHTTP(t, fixture, "service", 50000, 100)
	p := metadataFixtureParams(fixture.base)
	p.Set("query", `{service_name=~".+"}`)
	p.Set("step", "30s")
	metadataHas(t, get("alice", "labels", p, http.StatusOK), `"service_name"`)
	metadataHas(t, get("alice", "label/host/values", p, http.StatusOK), `"db-1"`)
	metadataHas(t, get("alice", "label/level/values", p, http.StatusOK), `"info"`)
	metadataHas(t, get("alice", "series", p, http.StatusOK), `"service_name":"db"`)
	metadataHas(t, get("alice", "detected_labels", p, http.StatusOK), `"label":"facility","cardinality":1`)
	metadataHas(t, get("alice", "index/stats", p, http.StatusOK), `"streams":1`, `"bytes":600000`, `"entries":12000`)
	metadataHas(t, get("bob", "index/volume", p, http.StatusOK), `"value":[1800000060,"750000"]`)
	metadataHas(t, get("alice", "index/volume_range", p, http.StatusOK),
		`[1800000029.999,"240000"]`, `[1800000060,"360000"]`)
	if fixture.searches != 0 {
		t.Fatalf("exact selections issued %d row searches", fixture.searches)
	}
	metadataHas(t, get("alice", "detected_fields", p, http.StatusOK), `"label":"state"`)
	// exact row scans page by time, so the result window bounds one millisecond, not the scan.
	p.Set("query", `{service_name=~"d."}`)
	metadataHas(t, get("alice", "index/stats", p, http.StatusOK), `"bytes":600000`, `"entries":12000`)
	p.Set("query", `{service_name="never-matches"}`)
	for _, path := range []string{"labels", "label/level/values", "detected_labels"} {
		body := metadataDecode[map[string]any](t, get("alice", path, p, http.StatusOK))
		if len(body) > 1 || body["data"] != nil || body["detectedLabels"] != nil {
			t.Fatalf("%s exposed labels for an empty selection: %v", path, body)
		}
	}
}

// Graylog indexes source in lower case, and so do the labels it backs: they are
// counted by aggregates and match whatever the case of the query.
func TestMetadataSourceLabels(t *testing.T) {
	for _, tt := range []struct {
		name, serviceField, label, query string
	}{
		{"host with keyword service", "service", "host", `{service_name="db"}`},
		{"default source service", "", "service_name", `{graylog_stream="app",service_name=~".*"}`},
		{"explicit source service", "source", "service_name", `{graylog_stream="app"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := &metadataFixture{base: time.Unix(1800000000, 0), mixedSource: true, copies: 6000}
			get := metadataHTTP(t, fixture, tt.serviceField, 10, 100)
			p := metadataFixtureParams(fixture.base)
			p.Set("query", tt.query)
			p.Set("targetLabels", tt.label)
			p.Set("step", "30s")
			metric := fmt.Sprintf(`"metric":{%q:"dc01"}`, tt.label)
			metadataHas(t, get("alice", "index/volume", p, http.StatusOK), metric+`,"value":[1800000060,"600000"]`)
			metadataHas(t, get("alice", "index/volume_range", p, http.StatusOK),
				metric+`,"values":[[1800000029.999,"240000"],[1800000060,"360000"]]`)
			if got := metadataDecode[wire.LabelResponse](t, get("alice", "label/"+tt.label+"/values", p, http.StatusOK)); !slices.Equal(got.Data, []string{"dc01"}) {
				t.Fatalf("discovered values = %v, want dc01", got.Data)
			}
			p.Set("query", `{host="DC01"}`)
			metadataHas(t, get("alice", "index/stats", p, http.StatusOK), `"streams":1`, `"entries":12000`)
			if fixture.searches != 0 {
				t.Fatalf("%d row searches, want none", fixture.searches)
			}
		})
	}
}

// the volume of a message counts under each readable stream that holds it.
func TestMetadataVolumeByStream(t *testing.T) {
	fixture := &metadataFixture{base: time.Unix(1800000000, 0)}
	get := metadataHTTP(t, fixture, "service", 100, 100)
	p := metadataFixtureParams(fixture.base)
	for _, query := range []string{`{graylog_stream=~".+"}`, `{graylog_stream=~".+",service_name=~"d."}`} {
		p.Set("query", query)
		p.Set("targetLabels", "graylog_stream")
		a, b := get("alice", "index/volume", p, http.StatusOK), get("bob", "index/volume", p, http.StatusOK)
		metadataHas(t, a, `"metric":{"graylog_stream":"app"},"value":[1800000060,"100"]`)
		metadataHas(t, b, `"metric":{"graylog_stream":"app"},"value":[1800000060,"100"]`, `"metric":{"graylog_stream":"audit"},"value":[1800000060,"65"]`)
		if strings.Contains(a, "audit") {
			t.Fatalf("alice sees the audit stream: %s", a)
		}
	}
	// as in loki, a label that is none of the stream's leaves nothing to count.
	for _, targets := range []string{"trace_id", "facility,nope"} {
		p.Set("targetLabels", targets)
		metadataHas(t, get("bob", "index/volume", p, http.StatusOK), `"result":[]`)
	}
	p.Set("query", `{service_name="db"}`)
	metadataHas(t, get("bob", "detected_labels", p, http.StatusOK), `"label":"graylog_stream","cardinality":2`)
}

// TestMetadataExactRowsAcrossShuffledTies fills one millisecond with more rows
// than a search page while Graylog reorders equal timestamps on every search:
// exact totals read every row once, and a millisecond larger than the result
// window fails instead of undercounting.
func TestMetadataExactRowsAcrossShuffledTies(t *testing.T) {
	fixture := &metadataFixture{base: time.Unix(1800000000, 0), copies: queryPageSize + 500, shuffle: true}
	get := metadataHTTP(t, fixture, "service", 50000, 100)
	p := metadataFixtureParams(fixture.base)
	p.Set("query", `{service_name=~"d."}`)
	p.Set("step", "30s")
	metadataHas(t, get("alice", "index/stats", p, http.StatusOK), `"bytes":150000`, `"entries":3000`)
	metadataHas(t, get("alice", "index/volume_range", p, http.StatusOK), `[1800000029.999,"60000"]`, `[1800000060,"90000"]`)

	fixture.copies = queryTieWindow + 1
	metadataHas(t, get("alice", "index/stats", p, http.StatusBadRequest), "index/stats exceeds Graylog result window of 10000 rows sharing one millisecond")
}

// TestMetadataNarrowedTimerange fails numeric routes, sampled or exact, when
// Graylog searched less than the requested range.
func TestMetadataNarrowedTimerange(t *testing.T) {
	fixture := &metadataFixture{base: time.Unix(1800000000, 0), narrow: 30 * time.Second}
	get := metadataHTTP(t, fixture, "service", 100, 100)
	p := metadataFixtureParams(fixture.base)
	p.Set("query", `{service_name=~"d."}`)
	for _, path := range []string{"index/stats", "series"} {
		metadataHas(t, get("alice", path, p, http.StatusBadRequest), "Graylog shortened the requested timerange")
	}
	p.Set("query", `{service_name="db"}`)
	metadataHas(t, get("alice", "index/stats", p, http.StatusBadRequest), "Graylog searched ")
}

func TestMetadataAggregateWithMissingAndLiteralLabels(t *testing.T) {
	for _, tt := range []struct {
		stored string
		want   string
	}{
		{"-", ""},
		{"(Empty Value)", "(Empty Value)"},
	} {
		t.Run(tt.stored, func(t *testing.T) {
			f := &metadataFixture{base: time.Unix(1800000000, 0), auditValue: tt.stored}
			h := metadataHandler{
				client: f,
				MetadataOptions: MetadataOptions{
					Model:  translate.Model{ServiceField: "service", LabelFields: []string{"facility", "audit_detail"}},
					Limits: translate.Limits{ScanLimit: 2, MaxBuckets: 10},
					Now:    func() time.Time { return f.base.Add(time.Hour) },
				},
			}
			p := metadataFixtureParams(f.base)
			p.Set("query", `{service_name="db"}`)
			r := httptest.NewRequest(http.MethodGet, "/loki/api/v1/index/stats?"+p.Encode(), nil)
			req, err := h.parseRequest(r, "bob", "index/stats")
			if err != nil {
				t.Fatal(err)
			}
			if err := h.load(req); err != nil {
				t.Fatal(err)
			}
			totals, exact, err := h.aggregateTotals(req, []string{"facility", "audit_detail", "service_name", "level"}, 0)
			if err != nil || !exact || len(totals) != 3 {
				t.Fatalf("invalid grouped result: %+v, exact=%t, error=%v", totals, exact, err)
			}
			for _, total := range totals {
				want := ""
				if total.labels["facility"] == "audit" {
					want = tt.want
				}
				if got, present := total.labels["audit_detail"]; got != want || present != (want != "") {
					t.Fatalf("got %q, present=%t for %v, want %q", got, present, total.labels, want)
				}
			}
			if tt.want != "" {
				return
			}
			// loki's volume leaves out a stream that lacks the target label.
			p.Set("targetLabels", "audit_detail")
			req, err = h.parseRequest(httptest.NewRequest(http.MethodGet, "/loki/api/v1/index/volume?"+p.Encode(), nil), "bob", "index/volume")
			if err != nil {
				t.Fatal(err)
			}
			volume, err := h.volume(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(volume)
			if err != nil || strings.Contains(string(body), `"metric"`) {
				t.Fatalf("volume %s (%v), want no series", body, err)
			}
			// unless the selector decides about that label itself.
			p.Set("query", `{service_name="db",audit_detail!="x"}`)
			req, err = h.parseRequest(httptest.NewRequest(http.MethodGet, "/loki/api/v1/index/volume?"+p.Encode(), nil), "bob", "index/volume")
			if err != nil {
				t.Fatal(err)
			}
			if volume, err = h.volume(req); err != nil {
				t.Fatal(err)
			}
			if body, err = json.Marshal(volume); err != nil || !strings.Contains(string(body), `"metric":{}`) {
				t.Fatalf("volume %s (%v), want one series without labels", body, err)
			}
		})
	}
}

func metadataFixtureParams(base time.Time) url.Values {
	return url.Values{"start": {fmt.Sprint(base.Unix())}, "end": {fmt.Sprint(base.Add(time.Minute).Unix())}}
}

func metadataLabelValues(t *testing.T, a, b string) {
	t.Helper()
	if av, bv := metadataDecode[wire.LabelResponse](t, a), metadataDecode[wire.LabelResponse](t, b); !slices.Equal(av.Data, []string{"app"}) ||
		!slices.Equal(bv.Data, []string{"app", "audit"}) {
		t.Fatalf("wrong scoped label values: %s / %s", a, b)
	}
}

func metadataHas(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(body, part) {
			t.Fatalf("missing %q in %s", part, body)
		}
	}
}

func metadataDecode[T any](t *testing.T, body string) T {
	t.Helper()
	var result T
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func metadataHTTP(t *testing.T, client *metadataFixture, serviceField string, scan, buckets int) func(string, string, url.Values, int) string {
	t.Helper()
	const issuer = "https://grafana.test/"
	const workload = "synthetic-workload"
	now := func() time.Time { return client.base.Add(time.Hour) }
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"keys":[{"kty":"EC","kid":"fixture","crv":"P-256","x":%q,"y":%q}]}`,
			enc(key.X.FillBytes(make([]byte, 32))), enc(key.Y.FillBytes(make([]byte, 32))))
	}))
	t.Cleanup(jwks.Close)
	verifier, err := identity.New(identity.Config{
		WorkloadHeader: "X-Workload", WorkloadSecret: []byte(workload), JWKSURL: jwks.URL,
		Issuer: issuer, Audience: "org:1", AllowedAuth: []string{"ldap"}, Now: now, Client: jwks.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterMetadata(mux, client, MetadataOptions{
		Model:  translate.Model{ServiceField: serviceField, LabelFields: []string{"facility"}},
		Limits: translate.Limits{ScanLimit: scan, MaxBuckets: buckets}, Now: now,
	})
	handler := verifier.Middleware(mux)
	return func(login, path string, params url.Values, wantStatus int) string {
		t.Helper()
		target := "/loki/api/v1/" + path
		var r *http.Request
		if path == "series" {
			r = httptest.NewRequest(http.MethodPost, target, strings.NewReader(params.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			r = httptest.NewRequest(http.MethodGet, target+"?"+params.Encode(), nil)
		}
		r.Header.Set("X-Grafana-User", "bob")
		if login != "" {
			payload := fmt.Sprintf(`{"iss":%q,"aud":"org:1","exp":%d,"type":"user","username":%q,"authenticatedBy":"ldap"}`,
				issuer, now().Add(time.Minute).Unix(), login)
			unsigned := enc([]byte(`{"alg":"ES256","kid":"fixture"}`)) + "." + enc([]byte(payload))
			digest := sha256.Sum256([]byte(unsigned))
			a, b, err := ecdsa.Sign(rand.Reader, key, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			signature := make([]byte, 64)
			a.FillBytes(signature[:32])
			b.FillBytes(signature[32:])
			r.Header.Set(identity.IDHeader, unsigned+"."+enc(signature))
			r.Header.Set("X-Workload", workload)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != wantStatus {
			t.Fatalf("%s as %s: status %d, want %d, body=%s", path, login, w.Code, wantStatus, w.Body)
		}
		return w.Body.String()
	}
}
