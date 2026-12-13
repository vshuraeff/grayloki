package lokiapi

import (
	"log/slog"
	"net/http"

	"grayloki/internal/lokiapi/wire"
)

// register static discovery on the mux protected by identity middleware.
func RegisterStaticDiscovery(mux *http.ServeMux) {
	limits := wire.DrilldownLimits{
		DiscoverLogLevels:   true,
		DiscoverServiceName: []string{"service_name"},
		LogLevelFields:      []string{"level"},
		// use Loki's discovery defaults for client-side query sizing.
		MaxEntriesLimitPerQuery: 5000,
		MaxQuerySeries:          500,
		MaxQueryBytesRead:       "0B",
		MaxQueryLength:          "0s",
		MaxQueryLookback:        "0s",
		MaxQueryRange:           "0s",
		OTLPConfig: wire.OTLPConfig{ResourceAttributes: wire.ResourceAttributes{
			AttributesConfig: []wire.AttributeConfig{},
		}},
		QueryTimeout:    "0s",
		RetentionPeriod: "0s",
		VolumeEnabled:   true,
	}

	mux.HandleFunc("GET /loki/api/v1/patterns", staticDiscoveryJSON(wire.NewPatternsResponse()))
	mux.HandleFunc("GET /loki/api/v1/drilldown-limits", staticDiscoveryJSON(wire.DrilldownLimitsResponse{
		Limits:  limits,
		Version: wire.BuildVersion,
	}))
}

func staticDiscoveryJSON(response any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := wire.WriteJSON(w, response); err != nil {
			slog.DebugContext(r.Context(), "write static Loki discovery response", "path", r.URL.Path, "error", err)
		}
	}
}
