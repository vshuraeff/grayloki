package main

import (
	"net/http"
	"strings"
	"testing"
)

// a workload header under a configured name is recorded redacted, as are the
// default name and the identity headers.
func TestHeadersRedactConfiguredWorkload(t *testing.T) {
	redact("x-custom-workload")
	const value = "fixture-header-value"
	h := http.Header{}
	for _, name := range []string{"X-Custom-Workload", "X-Grayloki-Workload", "Authorization", "Cookie", "X-Grafana-Id"} {
		h.Set(name, value)
	}
	h.Set("X-Other", "kept")
	got := headers(h)
	for name, recorded := range got {
		if strings.Contains(recorded, value) {
			t.Errorf("%s recorded verbatim", name)
		}
	}
	if got["X-Other"] != "kept" {
		t.Errorf("X-Other = %q, want kept", got["X-Other"])
	}
}
