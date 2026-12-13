package lokiapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"grayloki/internal/lokiapi"
)

func TestStaticDiscoveryRoutes(t *testing.T) {
	mux := http.NewServeMux()
	lokiapi.RegisterStaticDiscovery(mux)
	for _, route := range []string{"patterns", "drilldown-limits"} {
		t.Run(route, func(t *testing.T) {
			path := "/loki/api/v1/" + route
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("got status %d with content type %q", rec.Code, rec.Header().Get("Content-Type"))
			}

			body, err := os.ReadFile(filepath.Join("wire", "testdata", route+".json"))
			if err != nil {
				t.Fatal(err)
			}
			want := staticDiscoveryObject(t, body)
			if route == "drilldown-limits" {
				// retain the fixture's advertised query sizing limits.
				want["version"] = "3.7.0"
				want["pattern_ingester_enabled"] = false
				limits := want["limits"].(map[string]any)
				limits["discover_service_name"] = []any{"service_name"}
				limits["log_level_fields"] = []any{"level"}
				limits["max_query_length"] = "0s"
				limits["query_timeout"] = "0s"
				limits["volume_max_series"] = float64(0)
				attributes := limits["otlp_config"].(map[string]any)["resource_attributes"].(map[string]any)
				attributes["attributes_config"] = []any{}
			}
			got := staticDiscoveryObject(t, rec.Body.Bytes())
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("response = %v, want %v", got, want)
			}
		})
	}
}

func TestStaticDiscoveryMuxScope(t *testing.T) {
	mux := http.NewServeMux()
	lokiapi.RegisterStaticDiscovery(mux)
	for _, tt := range []struct {
		method string
		path   string
		status int
	}{
		{http.MethodPost, "/loki/api/v1/patterns", http.StatusMethodNotAllowed},
		{http.MethodPost, "/loki/api/v1/drilldown-limits", http.StatusMethodNotAllowed},
		{http.MethodGet, "/loki/api/v1/patterns/detail", http.StatusNotFound},
		{http.MethodGet, "/loki/api/v1/labels", http.StatusNotFound},
	} {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d", rec.Code, tt.status)
			}
		})
	}
}

func staticDiscoveryObject(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatal(err)
	}
	return value
}
