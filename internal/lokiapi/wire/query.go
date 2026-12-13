package wire

import (
	"encoding/json"
	"fmt"
	"strconv"
)

type QueryResponse struct {
	Status   string    `json:"status"`
	Data     queryData `json:"data"`
	Warnings []string  `json:"warnings,omitempty"`
}

// field order follows loki: grafana reads encodingFlags before it parses result.
type queryData struct {
	ResultType    string     `json:"resultType"`
	EncodingFlags []string   `json:"encodingFlags,omitempty"`
	Result        any        `json:"result"`
	Stats         QueryStats `json:"stats"`
}

type QueryMetadata struct {
	Stats    QueryStats
	Warnings []string
}

func newQueryResponse(resultType string, result any, metadata QueryMetadata) QueryResponse {
	return QueryResponse{
		Status: success,
		Data: queryData{
			ResultType: resultType,
			Result:     result,
			Stats:      metadata.Stats,
		},
		Warnings: metadata.Warnings,
	}
}

func NewMatrixResponse(series []MatrixSeries, metadata QueryMetadata) QueryResponse {
	return newQueryResponse("matrix", jsonArray[MatrixSeries](series), metadata)
}

func NewVectorResponse(series []VectorSeries, metadata QueryMetadata) QueryResponse {
	return newQueryResponse("vector", jsonArray[VectorSeries](series), metadata)
}

func NewScalarResponse(value Sample, metadata QueryMetadata) QueryResponse {
	return newQueryResponse("scalar", value, metadata)
}

type MatrixSeries struct {
	Metric Labels            `json:"metric"`
	Values jsonArray[Sample] `json:"values"`
}

type VectorSeries struct {
	Metric Labels `json:"metric"`
	Value  Sample `json:"value"`
}

type Sample struct {
	TimestampMillis int64
	Value           float64
}

func (s Sample) MarshalJSON() ([]byte, error) {
	// Loki sends a numeric time in seconds and a quoted sample value.
	seconds := strconv.FormatInt(s.TimestampMillis/1000, 10)
	millis := s.TimestampMillis % 1000
	if millis < 0 {
		millis = -millis
		if seconds == "0" {
			seconds = "-0"
		}
	}
	if millis != 0 {
		seconds = fmt.Sprintf("%s.%03d", seconds, millis)
	}
	return json.Marshal([2]any{
		json.Number(seconds),
		strconv.FormatFloat(s.Value, 'f', -1, 64),
	})
}
