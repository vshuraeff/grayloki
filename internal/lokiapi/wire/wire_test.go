package wire_test

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"grayloki/internal/lokiapi/wire"
)

func TestQueryGoldens(t *testing.T) {
	debug, info := fixtureStreams()
	tests := []struct {
		name  string
		build func(wire.QueryMetadata) wire.QueryResponse
	}{
		{"streams", func(meta wire.QueryMetadata) wire.QueryResponse {
			return wire.NewStreamsResponse([]wire.Stream{debug, info}, nil, meta)
		}},
		{"streams-categorized", func(meta wire.QueryMetadata) wire.QueryResponse {
			flags := wire.ParseEncodingFlags("categorize-labels")
			return wire.NewStreamsResponse([]wire.Stream{debug, info}, flags, meta)
		}},
		{"matrix", func(meta wire.QueryMetadata) wire.QueryResponse {
			values := []wire.Sample{
				{TimestampMillis: 1796899380000, Value: 1},
				{TimestampMillis: 1796899410000, Value: 1},
				{TimestampMillis: 1796899440000, Value: 1},
				{TimestampMillis: 1796899470000, Value: 1},
				{TimestampMillis: 1796899500000, Value: 1},
			}
			return wire.NewMatrixResponse([]wire.MatrixSeries{{Values: values}}, meta)
		}},
		{"vector", func(meta wire.QueryMetadata) wire.QueryResponse {
			value := wire.Sample{TimestampMillis: 1796899520000, Value: 2}
			return wire.NewVectorResponse([]wire.VectorSeries{{Value: value}}, meta)
		}},
		{"scalar", func(meta wire.QueryMetadata) wire.QueryResponse {
			return wire.NewScalarResponse(wire.Sample{TimestampMillis: 7565344850173000, Value: 2}, meta)
		}},
		{"index-volume", func(meta wire.QueryMetadata) wire.QueryResponse {
			value := wire.Sample{TimestampMillis: 1796899520000, Value: 189}
			return wire.NewVectorResponse([]wire.VectorSeries{{Metric: wire.Labels{"service_name": "db"}, Value: value}}, meta)
		}},
		{"index-volume-range", func(meta wire.QueryMetadata) wire.QueryResponse {
			values := []wire.Sample{
				{TimestampMillis: 1796899409999, Value: 14},
				{TimestampMillis: 1796899439999, Value: 45},
				{TimestampMillis: 1796899469999, Value: 45},
				{TimestampMillis: 1796899499999, Value: 45},
				{TimestampMillis: 1796899520000, Value: 31},
			}
			return wire.NewMatrixResponse([]wire.MatrixSeries{{Metric: wire.Labels{"service_name": "db"}, Values: values}}, meta)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := readFixture(t, tt.name+".json")
			// query stats for the same request vary with timing and cache state.
			observed := decode[struct {
				Data struct {
					Stats wire.QueryStats `json:"stats"`
				} `json:"data"`
			}](t, fixture)
			assertResponse(t, tt.build(wire.QueryMetadata{Stats: observed.Data.Stats}), fixture)
		})
	}
}

func TestDiscoveryGoldens(t *testing.T) {
	tests := []struct {
		name  string
		build func(*testing.T, []byte) any
	}{
		{"labels", func(t *testing.T, fixture []byte) any {
			return wire.NewLabelResponse(decode[wire.LabelResponse](t, fixture).Data)
		}},
		{"label-values", func(t *testing.T, fixture []byte) any {
			return wire.NewLabelResponse(decode[wire.LabelResponse](t, fixture).Data)
		}},
		{"series", func(t *testing.T, fixture []byte) any {
			observed := decode[wire.DataResponse[[]wire.Labels]](t, fixture)
			return wire.NewSeriesResponse(observed.Data)
		}},
		{"index-stats", decodeFixture[wire.IndexStatsResponse]},
		{"detected-labels", decodeFixture[wire.DetectedLabelsResponse]},
		{"detected-fields", decodeFixture[wire.DetectedFieldsResponse]},
		{"detected-field-values", decodeFixture[wire.DetectedFieldsResponse]},
		{"patterns", func(_ *testing.T, _ []byte) any { return wire.NewPatternsResponse() }},
		{"drilldown-limits", decodeFixture[wire.DrilldownLimitsResponse]},
		{"buildinfo", decodeFixture[wire.BuildInfoResponse]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := readFixture(t, tt.name+".json")
			assertResponse(t, tt.build(t, fixture), fixture)
		})
	}
}

func TestTailGolden(t *testing.T) {
	debug, info := fixtureStreams()
	debug.Entries[0].Parsed = nil
	info.Entries[0].Parsed = nil
	frame, err := json.Marshal(wire.NewTailResponse([]wire.Stream{info, debug}, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	assertJSON(t, frame, readFixture(t, "tail.json"))
}

func TestParseErrorGolden(t *testing.T) {
	rec := httptest.NewRecorder()
	message := "parse error at line 1, col 2: syntax error: unexpected $end, expecting IDENTIFIER or }"
	if err := wire.WriteError(rec, http.StatusBadRequest, message); err != nil {
		t.Fatal(err)
	}
	status, err := strconv.Atoi(strings.TrimSpace(string(readFixture(t, "parse-error.status"))))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Code != status || rec.Body.String() != string(readFixture(t, "parse-error.txt")) {
		t.Fatalf("got HTTP %d with body %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("got unexpected error content type %q", rec.Header().Get("Content-Type"))
	}
}

func TestTailFlattensAndGroupsLabels(t *testing.T) {
	stream := wire.Stream{
		Labels: wire.Labels{"host": "db-1"},
		Entries: []wire.Entry{
			{TimestampNanos: 1, Line: "first", StructuredMetadata: wire.Labels{"trace_id": "a"}},
			{TimestampNanos: 2, Line: "second", StructuredMetadata: wire.Labels{"trace_id": "b"}},
			{TimestampNanos: 3, Line: "third", StructuredMetadata: wire.Labels{"trace_id": "a"}},
		},
	}
	dropped := []wire.DroppedEntry{{TimestampNanos: 4, Labels: stream.Labels}}
	frame, err := json.Marshal(wire.NewTailResponse([]wire.Stream{stream}, dropped, nil))
	if err != nil {
		t.Fatal(err)
	}
	assertJSON(t, frame, []byte(`{
		"streams": [
			{"stream":{"host":"db-1","trace_id":"a"},"values":[["1","first"],["3","third"]]},
			{"stream":{"host":"db-1","trace_id":"b"},"values":[["2","second"]]}
		],
		"dropped_entries":[{"timestamp":"4","labels":{"host":"db-1"}}]
	}`))
}

func TestCategorizedTailWithoutEntryLabels(t *testing.T) {
	streams := []wire.Stream{{Entries: []wire.Entry{{TimestampNanos: 1, Line: "only"}}}}
	flags := wire.ParseEncodingFlags("categorize-labels,categorize-labels")
	frame, err := json.Marshal(wire.NewTailResponse(streams, nil, flags))
	if err != nil {
		t.Fatal(err)
	}
	assertJSON(t, frame, []byte(`{
		"streams":[{"stream":{},"values":[["1","only",{}]]}],
		"encodingFlags":["categorize-labels"]
	}`))
}

func TestSampleEncoding(t *testing.T) {
	sample := wire.Sample{TimestampMillis: -125, Value: math.Inf(1)}
	encoded, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	assertJSON(t, encoded, []byte(`[-0.125,"+Inf"]`))
}

func TestEmptyDiscoveryResponses(t *testing.T) {
	assertResponse(t, wire.NewLabelResponse(nil), []byte(`{"status":"success"}`))
	assertResponse(t, wire.NewSeriesResponse(nil), []byte(`{"status":"success","data":[]}`))
	assertResponse(t, wire.DetectedLabelsResponse{}, []byte(`{}`))
	assertResponse(t, wire.DetectedFieldsResponse{}, []byte(`{}`))
}

func fixtureStreams() (wire.Stream, wire.Stream) {
	debug := wire.Stream{
		Labels: wire.Labels{"facility": "app", "host": "db-1", "level": "debug", "service_name": "db"},
		Entries: []wire.Entry{{
			TimestampNanos:     1796899496546000000,
			Line:               `db request id=299 status=500 duration_ms=263 msg="handled POST /v1/items/0"`,
			StructuredMetadata: wire.Labels{"detected_level": "debug", "trace_id": "tr10"},
			Parsed:             wire.Labels{"duration_ms": "263", "id": "299", "msg": "handled POST /v1/items/0", "status": "500"},
		}},
	}
	info := wire.Stream{
		Labels: wire.Labels{"facility": "app", "host": "db-1", "level": "info", "service_name": "db"},
		Entries: []wire.Entry{{
			TimestampNanos:     1796899460546000000,
			Line:               `db request id=296 status=200 duration_ms=152 msg="handled GET /v1/items/10"`,
			StructuredMetadata: wire.Labels{"detected_level": "info", "trace_id": "tr7"},
			Parsed:             wire.Labels{"duration_ms": "152", "id": "296", "msg": "handled GET /v1/items/10", "status": "200"},
		}},
	}
	return debug, info
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	fixture, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func decode[T any](t *testing.T, body []byte) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func decodeFixture[T any](t *testing.T, fixture []byte) any {
	t.Helper()
	return decode[T](t, fixture)
}

func assertResponse(t *testing.T, value any, fixture []byte) {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := wire.WriteJSON(rec, value); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("got HTTP %d with content type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	assertJSON(t, rec.Body.Bytes(), fixture)
}

func assertJSON(t *testing.T, got, want []byte) {
	t.Helper()
	asserted := decode[any](t, got)
	expected := decode[any](t, want)
	if !reflect.DeepEqual(asserted, expected) {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}
