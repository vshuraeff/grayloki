package engine

import (
	"context"
	"time"

	"grayloki/internal/logql"
)

// Measure selects what a bucket accumulates.
type Measure int

const (
	// MeasureCount counts entries.
	MeasureCount Measure = iota
	// MeasureBytes sums the byte size of entries.
	MeasureBytes
)

// BucketRequest asks a Source for Count consecutive buckets of the given
// Width. Bucket i covers the left-open interval
// (Start+i*Width, Start+(i+1)*Width], so an entry stamped exactly Start+Width
// belongs to bucket 0.
type BucketRequest struct {
	Selector *logql.LogSelectorExpr
	Measure  Measure
	Start    time.Time
	Width    time.Duration
	Count    int
}

// BucketSeries is one series of a BucketRequest: its labels and one value per
// bucket, the entry count for MeasureCount and the byte sum for MeasureBytes.
// Values has exactly Count elements.
//
// For MeasureBytes the source also fills Counts, the entry count of each
// bucket, with exactly Count elements: a window holding only zero-byte
// entries is occupied and yields 0, an empty window yields no sample. Counts
// is ignored for MeasureCount.
type BucketSeries struct {
	Labels Labels
	Values []float64
	Counts []float64
}

// Buckets is a Source's answer. Start and Width echo the request. Series with
// equal label sets are summed by the engine; series with no entries may be
// omitted.
type Buckets struct {
	Start  time.Time
	Width  time.Duration
	Series []BucketSeries
}

// Source supplies bucketed counts or bytes per series. The engine never
// fetches by itself and calls the Source once per range aggregation. A Source
// enforces its own bucket limit on BucketRequest.Count.
type Source interface {
	Buckets(ctx context.Context, req BucketRequest) (Buckets, error)
}
