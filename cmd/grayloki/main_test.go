package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogRequestsOmitsQueryAndCredentials(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	handler := logRequests(logger, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusTeapot)
	}))
	req := httptest.NewRequest(http.MethodGet, "/loki/api/v1/query_range?query=%7Bsecret%3D%22value%22%7D", nil)
	req.Header.Set("X-Grafana-Id", "token-value")
	req.Header.Set("X-Grayloki-Workload", "workload-value")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	line := buf.String()
	for _, leaked := range []string{"secret", "value", "token-value", "workload-value"} {
		if strings.Contains(line, leaked) {
			t.Errorf("request log holds %q: %s", leaked, line)
		}
	}
	var entry struct {
		Path        string `json:"path"`
		Status      int    `json:"status"`
		QueryLength int    `json:"query_length"`
	}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Path != "/loki/api/v1/query_range" || entry.Status != http.StatusTeapot || entry.QueryLength != len(`{secret="value"}`) {
		t.Errorf("log entry %+v", entry)
	}
}
