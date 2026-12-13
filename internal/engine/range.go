package engine

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"grayloki/internal/logql"
)

type rangeSeries struct {
	labels Labels
	key    string
	prefix []float64 // prefix[i] is the sum of the first i bucket values
	occ    []float64 // occ[i] is the number of entries in the first i buckets
}

func (ev *evaluator) rangeAgg(e *logql.RangeAggregationExpr) ([]vector, error) {
	if e.Left.Unwrap() != nil {
		return nil, &QueryError{Msg: "unwrapped range aggregations are not supported"}
	}
	var measure Measure
	switch e.Op {
	case logql.RangeCountOverTime, logql.RangeRate, logql.RangeAbsentOverTime:
		measure = MeasureCount
	case logql.RangeBytesOverTime, logql.RangeBytesRate:
		measure = MeasureBytes
	default:
		return nil, &QueryError{Msg: fmt.Sprintf("range aggregation %s is not supported", e.Op)}
	}
	if e.Range <= 0 {
		return nil, &QueryError{Msg: "range must be positive"}
	}

	// every window starts on a multiple of step after the first one, so
	// buckets of gcd(step, range) tile all windows exactly
	width, stride := e.Range, 0
	if ev.steps > 1 {
		width = gcd(ev.step, e.Range)
		stride = int(ev.step / width)
	}
	perWindow := int(e.Range / width)
	req := BucketRequest{
		Selector: e.Left,
		Measure:  measure,
		Start:    ev.start.Add(-e.Offset - e.Range),
		Width:    width,
		Count:    (ev.steps-1)*stride + perWindow,
	}
	got, err := ev.src.Buckets(ev.ctx, req)
	if err != nil {
		return nil, err
	}
	series, err := prepare(req, got)
	if err != nil {
		return nil, err
	}

	seconds := e.Range.Seconds()
	vecs := make([]vector, ev.steps)
	var absent Labels
	if e.Op == logql.RangeAbsentOverTime {
		absent = absentLabels(e.Left.Matchers)
	}
	for k := range vecs {
		if k&255 == 0 {
			if err := ev.ctx.Err(); err != nil {
				return nil, err
			}
		}
		from := k * stride
		var vec vector
		for _, s := range series {
			if s.occ[from+perWindow]-s.occ[from] <= 0 {
				continue
			}
			sum := s.prefix[from+perWindow] - s.prefix[from]
			switch e.Op {
			case logql.RangeRate, logql.RangeBytesRate:
				sum /= seconds
			}
			vec = append(vec, sample{labels: s.labels, key: s.key, v: sum})
		}
		if e.Op == logql.RangeAbsentOverTime {
			if len(vec) > 0 {
				vec = nil
			} else {
				vec = vector{{labels: absent, key: absent.key(), v: 1}}
			}
		}
		vecs[k] = vec
	}
	return vecs, nil
}

// prepare validates a Source answer and turns it into prefix sums of values
// and entry counts per label set, sorted by key. Series with equal labels are
// summed.
func prepare(req BucketRequest, got Buckets) ([]rangeSeries, error) {
	if !got.Start.Equal(req.Start) || got.Width != req.Width {
		return nil, fmt.Errorf("source answered buckets of %s from %s, asked for %s from %s",
			got.Width, got.Start.UTC().Format(time.RFC3339Nano), req.Width, req.Start.UTC().Format(time.RFC3339Nano))
	}
	byKey := map[string]*rangeSeries{}
	for _, s := range got.Series {
		if len(s.Values) != req.Count {
			return nil, fmt.Errorf("source answered %d buckets for series %v, asked for %d", len(s.Values), s.Labels, req.Count)
		}
		bytes := req.Measure == MeasureBytes
		if bytes && len(s.Counts) != req.Count {
			return nil, fmt.Errorf("source answered %d entry counts for series %v, asked for %d", len(s.Counts), s.Labels, req.Count)
		}
		key := s.Labels.key()
		rs, ok := byKey[key]
		if !ok {
			rs = &rangeSeries{labels: s.Labels, key: key, prefix: make([]float64, req.Count+1)}
			if bytes {
				rs.occ = make([]float64, req.Count+1)
			}
			byKey[key] = rs
		}
		for i, v := range s.Values {
			rs.prefix[i+1] += v
		}
		if bytes {
			for i, c := range s.Counts {
				rs.occ[i+1] += c
			}
		}
	}
	out := make([]rangeSeries, 0, len(byKey))
	for _, rs := range byKey {
		for i := 1; i < len(rs.prefix); i++ {
			rs.prefix[i] += rs.prefix[i-1]
			if rs.occ != nil {
				rs.occ[i] += rs.occ[i-1]
			}
		}
		if rs.occ == nil {
			rs.occ = rs.prefix
		}
		out = append(out, *rs)
	}
	slices.SortFunc(out, func(a, b rangeSeries) int { return strings.Compare(a.key, b.key) })
	return out, nil
}

// absentLabels are the labels of absent_over_time: the equality matchers of
// the selector whose label name appears in no other matcher. An empty value
// is no label and the metric name is never kept, as in Loki.
func absentLabels(matchers []logql.Matcher) Labels {
	out := Labels{}
	var dropped []string
	for _, m := range matchers {
		if m.Name == metricName {
			continue
		}
		if _, seen := out[m.Name]; m.Type == logql.MatchEqual && !seen {
			if m.Value != "" {
				out[m.Name] = m.Value
			}
		} else {
			dropped = append(dropped, m.Name)
		}
	}
	for _, name := range dropped {
		delete(out, name)
	}
	return out
}

func gcd(a, b time.Duration) time.Duration {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}
