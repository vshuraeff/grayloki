//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/lokiapi/wire"
)

func TestFacadeDualStreamMetadata(t *testing.T) {
	lab := newTestLab()
	window, err := lab.SeedWindow()
	if err != nil {
		t.Fatal(err)
	}
	stamp := window.To.Add(-seedMargin)
	window = Window{From: stamp.Add(-time.Second), To: stamp.Add(time.Second)}
	admin := lab.GraylogAdmin()
	body, err := lab.doOK(t.Context(), http.MethodPost, lab.cfg.GraylogURL+"/api/search/messages", admin.auth, graylog.MessagesRequest{
		Query: `seed_id:"` + dualID + `"`, Timerange: graylog.Timerange{From: window.From, To: window.To},
		Size: 2, Fields: []string{"seed_id", "gl2_accounted_message_size"},
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := acceptanceDecode[graylog.TabularResponse](t, body)
	if len(doc.Datarows) != 1 {
		t.Fatalf("direct Graylog query returned %d fixture rows, want one", len(doc.Datarows))
	}
	bytes, ok := doc.Value(doc.Datarows[0], "gl2_accounted_message_size")
	wantBytes, err := strconv.ParseUint(fmt.Sprint(bytes), 10, 64)
	if !ok || err != nil || wantBytes == 0 {
		t.Fatalf("dual-stream fixture lacks positive accounted bytes, got %v", bytes)
	}

	const query = `{service_name="web",graylog_stream=~"app|app-errors"}`
	for _, tc := range []struct {
		user   User
		titles []string
	}{{alice, []string{"app"}}, {bob, []string{"app", "app-errors"}}} {
		t.Run(tc.user.Login, func(t *testing.T) {
			params := acceptanceRange(window, query)
			fetch := func(route string) []byte { return acceptanceResource(t, lab, tc.user, route, params) }
			response := acceptanceDecode[wire.LabelResponse](t, fetch("label/graylog_stream/values"))
			if response.Status != "success" || !slices.Equal(response.Data, tc.titles) {
				t.Fatalf("stream label values = %v, want %v", response, tc.titles)
			}
			detected := acceptanceDecode[wire.DetectedLabelsResponse](t, fetch("detected_labels"))
			if !slices.Contains(detected.DetectedLabels, wire.DetectedLabel{Label: "graylog_stream", Cardinality: uint64(len(tc.titles))}) {
				t.Fatalf("detected labels = %+v, want graylog_stream cardinality %d", detected, len(tc.titles))
			}
			stats := acceptanceDecode[wire.IndexStatsResponse](t, fetch("index/stats"))
			if stats.Entries != 1 || stats.Streams != 1 || stats.Bytes != wantBytes {
				t.Fatalf("index stats = %+v, want one entry, one stream and %d bytes", stats, wantBytes)
			}
			params.Set("targetLabels", "service_name")
			params.Set("step", "30s")
			for _, route := range []string{"index/volume", "index/volume_range"} {
				volumes := acceptanceVector(t, fetch(route))
				if len(volumes) != 1 || len(volumes[0].Metric) != 1 || volumes[0].Metric["service_name"] != "web" {
					t.Fatalf("%s has unexpected series: %v", route, volumes)
				}
				if got := acceptanceSample(t, volumes[0].Value); got != float64(wantBytes) {
					t.Fatalf("%s volume = %g, want %d bytes", route, got, wantBytes)
				}
			}
		})
	}
}

func TestFacadeDrilldownShapes(t *testing.T) {
	lab := newTestLab()
	window, err := lab.SeedWindow()
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{
		"labels", "label/service_name/values", "index/stats", "index/volume", "index/volume_range",
		"detected_labels", "detected_fields", "detected_field/status/values", "patterns", "drilldown-limits",
	} {
		t.Run(route, func(t *testing.T) {
			params := acceptanceRange(window, `{service_name="db",facility="app"}`)
			params.Set("limit", "10")
			params.Set("line_limit", "10")
			params.Set("step", "30s")
			params.Set("targetLabels", "service_name")
			if route == "patterns" {
				params.Set("query", `{service_name="no-such-wire-fixture-service"}`)
			}
			facade := acceptanceResource(t, lab, alice, route, params)
			assertDrilldownShape(t, route, facade)
			t.Run("loki", func(t *testing.T) {
				var oracle []byte
				var err error
				if route == "drilldown-limits" {
					// the lab's single-tenant Loki needs a tenant context for live limits.
					oracle, err = os.ReadFile("../internal/lokiapi/wire/testdata/drilldown-limits.json")
				} else {
					oracle, err = lab.doOK(t.Context(), http.MethodGet, lab.cfg.LokiURL+"/loki/api/v1/"+route+"?"+params.Encode(), nil, nil)
				}
				if err != nil {
					t.Fatal(err)
				}
				assertDrilldownShape(t, route, oracle)
			})
		})
	}
}

func assertDrilldownShape(t *testing.T, route string, body []byte) {
	t.Helper()
	switch route {
	case "labels", "label/service_name/values":
		response := acceptanceDecode[wire.LabelResponse](t, body)
		required := "db"
		if route == "labels" {
			required = "service_name"
		}
		if response.Status != "success" || !slices.Contains(response.Data, required) {
			t.Fatalf("expected success with %q in data, got %s", required, excerpt(body))
		}
	case "index/stats":
		fields := acceptanceDecode[map[string]json.RawMessage](t, body)
		for _, name := range []string{"streams", "chunks", "bytes", "entries"} {
			if fields[name] == nil || acceptanceDecode[*uint64](t, fields[name]) == nil {
				t.Fatalf("stats lacks a numeric %s", name)
			}
		}
	case "index/volume":
		result := acceptanceVector(t, body)
		if len(result) != 1 || result[0].Metric["service_name"] != "db" || acceptanceSample(t, result[0].Value) <= 0 {
			t.Fatalf("expected positive db volume, got %s", excerpt(body))
		}
	case "index/volume_range":
		response := acceptanceDecode[struct {
			Status string `json:"status"`
			lokiResponse
		}](t, body)
		if response.Status != "success" || response.Data.ResultType != "matrix" || len(response.Data.Result) != 1 ||
			response.Data.Result[0].Metric["service_name"] != "db" || len(response.Data.Result[0].Values) < 2 {
			t.Fatalf("expected a db volume matrix, got %s", excerpt(body))
		}
		for _, sample := range response.Data.Result[0].Values {
			acceptanceSample(t, sample)
		}
	case "detected_labels":
		response := acceptanceDecode[wire.DetectedLabelsResponse](t, body)
		if !slices.Contains(response.DetectedLabels, wire.DetectedLabel{Label: "service_name", Cardinality: 1}) {
			t.Fatalf("expected detected service_name with cardinality 1, got %s", excerpt(body))
		}
	case "detected_fields", "detected_field/status/values":
		response := acceptanceDecode[wire.DetectedFieldsResponse](t, body)
		if response.Limit != 10 {
			t.Fatalf("expected echoed detected-field limit, got %s", excerpt(body))
		}
		if route == "detected_fields" && !slices.ContainsFunc(response.Fields, func(f wire.DetectedField) bool {
			return f.Label == "status" && f.Type == "int" && f.Cardinality > 0 && slices.Contains(f.Parsers, "logfmt")
		}) {
			t.Fatalf("expected status to be detected as an integer from logfmt, got %s", excerpt(body))
		}
		if route != "detected_fields" && len(response.Values) == 0 {
			t.Fatal("expected nonempty detected status values")
		}
	case "patterns":
		response := acceptanceDecode[wire.DataResponse[[]json.RawMessage]](t, body)
		if response.Status != "success" || response.Data == nil || len(response.Data) != 0 {
			t.Fatalf("expected a success envelope with an empty patterns array, got %s", excerpt(body))
		}
	case "drilldown-limits":
		response := acceptanceDecode[wire.DrilldownLimitsResponse](t, body)
		if response.Version == "" || response.Limits.MaxEntriesLimitPerQuery <= 0 || response.Limits.MaxQuerySeries <= 0 {
			t.Fatalf("expected versioned Drilldown limits, got %s", excerpt(body))
		}
	default:
		t.Fatalf("no shape check for %s", route)
	}
}

type acceptanceVolumePoint struct {
	Metric map[string]string `json:"metric"`
	Value  []json.RawMessage `json:"value"`
}

func acceptanceVector(t *testing.T, body []byte) []acceptanceVolumePoint {
	t.Helper()
	response := acceptanceDecode[wire.DataResponse[struct {
		ResultType string                  `json:"resultType"`
		Result     []acceptanceVolumePoint `json:"result"`
	}]](t, body)
	if response.Status != "success" || response.Data.ResultType != "vector" {
		t.Fatalf("expected volume vector, got %s", excerpt(body))
	}
	return response.Data.Result
}

func acceptanceSample(t *testing.T, pair []json.RawMessage) float64 {
	t.Helper()
	if len(pair) != 2 || acceptanceDecode[float64](t, pair[0]) <= 0 {
		t.Fatalf("invalid volume sample timestamp or arity")
	}
	value, err := strconv.ParseFloat(acceptanceDecode[string](t, pair[1]), 64)
	if err != nil {
		t.Fatalf("decode volume sample: %v", err)
	}
	return value
}

func acceptanceRange(window Window, query string) url.Values {
	return url.Values{
		"query": {query},
		"start": {strconv.FormatInt(window.From.UnixNano(), 10)},
		"end":   {strconv.FormatInt(window.To.UnixNano(), 10)},
	}
}

func acceptanceResource(t *testing.T, lab *Lab, user User, route string, params url.Values) []byte {
	t.Helper()
	path := lab.cfg.GrafanaURL + "/api/datasources/uid/" + dsGrayloki + "/resources/" + route + "?" + params.Encode()
	body, err := lab.doOK(t.Context(), http.MethodGet, path, basicAuth(user.Login, user.Password), nil)
	if err != nil {
		t.Fatalf("datasource resource %s as %s: %v", route, user.Login, err)
	}
	return body
}

func acceptanceDecode[T any](t *testing.T, body []byte) T {
	t.Helper()
	var response T
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("decode acceptance response as %T: %v", response, err)
	}
	return response
}
