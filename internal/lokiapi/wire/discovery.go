package wire

const BuildVersion = "3.7.0"

type DataResponse[T any] struct {
	Status string `json:"status"`
	Data   T      `json:"data"`
}

type LabelResponse struct {
	Status string   `json:"status"`
	Data   []string `json:"data,omitempty"`
}

func NewLabelResponse(values []string) LabelResponse {
	return LabelResponse{Status: success, Data: values}
}

func NewSeriesResponse(series []Labels) DataResponse[[]Labels] {
	if series == nil {
		series = []Labels{}
	}
	return DataResponse[[]Labels]{Status: success, Data: series}
}

func NewPatternsResponse() DataResponse[[]struct{}] {
	return DataResponse[[]struct{}]{Status: success, Data: []struct{}{}}
}

type IndexStatsResponse struct {
	Streams uint64 `json:"streams"`
	Chunks  uint64 `json:"chunks"`
	Bytes   uint64 `json:"bytes"`
	Entries uint64 `json:"entries"`
}

type DetectedLabelsResponse struct {
	DetectedLabels []DetectedLabel `json:"detectedLabels,omitempty"`
}

type DetectedLabel struct {
	Label       string `json:"label,omitempty"`
	Cardinality uint64 `json:"cardinality,omitempty"`
}

type DetectedFieldsResponse struct {
	Fields []DetectedField `json:"fields,omitempty"`
	Limit  uint32          `json:"limit,omitempty"`
	Values []string        `json:"values,omitempty"`
}

type DetectedField struct {
	Label       string   `json:"label,omitempty"`
	Type        string   `json:"type,omitempty"`
	Cardinality uint64   `json:"cardinality,omitempty"`
	Parsers     []string `json:"parsers"`
	JSONPath    []string `json:"jsonPath,omitempty"`
}

type DrilldownLimitsResponse struct {
	Limits                 DrilldownLimits `json:"limits"`
	PatternIngesterEnabled bool            `json:"pattern_ingester_enabled"`
	Version                string          `json:"version"`
}

type DrilldownLimits struct {
	DiscoverLogLevels         bool       `json:"discover_log_levels"`
	DiscoverServiceName       []string   `json:"discover_service_name"`
	LogLevelFields            []string   `json:"log_level_fields"`
	MaxEntriesLimitPerQuery   int        `json:"max_entries_limit_per_query"`
	MaxLineSizeTruncate       bool       `json:"max_line_size_truncate"`
	MaxQueryBytesRead         string     `json:"max_query_bytes_read"`
	MaxQueryLength            string     `json:"max_query_length"`
	MaxQueryLookback          string     `json:"max_query_lookback"`
	MaxQueryRange             string     `json:"max_query_range"`
	MaxQuerySeries            int        `json:"max_query_series"`
	MetricAggregationEnabled  bool       `json:"metric_aggregation_enabled"`
	OTLPConfig                OTLPConfig `json:"otlp_config"`
	PatternPersistenceEnabled bool       `json:"pattern_persistence_enabled"`
	QueryTimeout              string     `json:"query_timeout"`
	RetentionPeriod           string     `json:"retention_period"`
	VolumeEnabled             bool       `json:"volume_enabled"`
	VolumeMaxSeries           int        `json:"volume_max_series"`
}

type OTLPConfig struct {
	ResourceAttributes ResourceAttributes `json:"resource_attributes"`
}

type ResourceAttributes struct {
	AttributesConfig []AttributeConfig `json:"attributes_config"`
}

type AttributeConfig struct {
	Action     string   `json:"action"`
	Attributes []string `json:"attributes"`
}

type BuildInfoResponse struct {
	Version   string `json:"version"`
	Revision  string `json:"revision"`
	Branch    string `json:"branch"`
	BuildUser string `json:"buildUser"`
	BuildDate string `json:"buildDate"`
	GoVersion string `json:"goVersion"`
}
