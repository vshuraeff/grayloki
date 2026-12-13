package engine

import (
	"sort"
	"strings"
	"time"
)

// metricName is the label Prometheus-style engines reserve for a metric name.
const metricName = "__name__"

// Labels is a label set. It converts directly to the wire encoder's label type.
type Labels map[string]string

// ResultType names the shape of a Result.
type ResultType string

const (
	ResultMatrix ResultType = "matrix"
	ResultVector ResultType = "vector"
	ResultScalar ResultType = "scalar"
)

// Sample is a value at an evaluation time.
type Sample struct {
	T time.Time
	V float64
}

// Series is one matrix row: samples at the steps where the series exists.
type Series struct {
	Metric  Labels
	Samples []Sample
}

// VectorSample is one instant vector element.
type VectorSample struct {
	Metric Labels
	Sample
}

// Result is the outcome of Evaluate. Type selects the populated field:
// Matrix for range queries, Vector for instant queries and Scalar for an
// instant query that is a bare number. Matrix series and vector elements are
// sorted by label set.
type Result struct {
	Type   ResultType
	Matrix []Series
	Vector []VectorSample
	Scalar Sample
}

// QueryError reports a query the engine cannot evaluate as asked: an
// unsupported construct or an invalid time range. Callers map it to a client
// error; any other error comes from the Source.
type QueryError struct {
	Msg string
}

func (e *QueryError) Error() string { return e.Msg }

// key is the canonical encoding of a label set. Byte order of keys equals
// Prometheus label-set order.
func (l Labels) key() string {
	if len(l) == 0 {
		return ""
	}
	names := make([]string, 0, len(l))
	for n := range l {
		names = append(names, n)
	}
	sort.Strings(names)
	var sb strings.Builder
	for _, n := range names {
		sb.WriteString(n)
		sb.WriteByte(0)
		sb.WriteString(l[n])
		sb.WriteByte(0)
	}
	return sb.String()
}
