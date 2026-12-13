package lokiapi

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"grayloki/internal/engine"
	"grayloki/internal/graylog"
	"grayloki/internal/logql"
	"grayloki/internal/lokiapi/wire"
	"grayloki/internal/translate"
)

// queryMaxSeries is the max_query_series advertised by drilldown-limits.
const queryMaxSeries = 500

// queryMaxCells bounds the memory of a range aggregation before the functions
// around it reduce its series: windows times series, eight bytes each.
const queryMaxCells = 10_000_000

var errTooManySeries = &queryParamError{msg: fmt.Sprintf("maximum of series (%d) reached for a single query", queryMaxSeries)}

// metric evaluates a metric query. The start of a range query is aligned down to
// its step and the end up, as in Loki, so the last sample holds the newest rows.
func (a *queryAPI) metric(ctx context.Context, login string, expr logql.SampleExpr, req queryRequest) (wire.QueryResponse, error) {
	start, end, step := queryAlignToStep(req.start, req.step), queryAlignToStep(req.end, req.step), req.step
	if end.Before(req.end) {
		end = end.Add(step)
	}
	src := &querySource{
		api: a, login: login, start: start, end: end, step: step,
		ranges: map[*logql.LogSelectorExpr]queryRange{},
		budget: &queryBudget{limit: a.limits.ScanLimit},
	}
	queryCollectRanges(expr, nil, src.ranges)
	result, err := engine.Evaluate(ctx, expr, start, end, step, src)
	if err != nil {
		return wire.QueryResponse{}, err
	}
	var metadata wire.QueryMetadata
	if len(result.Matrix) > queryMaxSeries || len(result.Vector) > queryMaxSeries {
		if !req.partialSeries {
			return wire.QueryResponse{}, errTooManySeries
		}
		result.Matrix = result.Matrix[:min(len(result.Matrix), queryMaxSeries)]
		result.Vector = result.Vector[:min(len(result.Vector), queryMaxSeries)]
		metadata.Warnings = []string{errTooManySeries.msg + "; returning partial results"}
	}
	switch result.Type {
	case engine.ResultMatrix:
		series := make([]wire.MatrixSeries, len(result.Matrix))
		for i, s := range result.Matrix {
			samples := make([]wire.Sample, len(s.Samples))
			for j, p := range s.Samples {
				samples[j] = wire.Sample{TimestampMillis: p.T.UnixMilli(), Value: p.V}
			}
			series[i] = wire.MatrixSeries{Metric: wire.Labels(s.Metric), Values: samples}
		}
		return wire.NewMatrixResponse(series, metadata), nil
	case engine.ResultVector:
		series := make([]wire.VectorSeries, len(result.Vector))
		for i, s := range result.Vector {
			series[i] = wire.VectorSeries{Metric: wire.Labels(s.Metric), Value: wire.Sample{TimestampMillis: s.T.UnixMilli(), Value: s.V}}
		}
		return wire.NewVectorResponse(series, metadata), nil
	default:
		return wire.NewScalarResponse(wire.Sample{TimestampMillis: result.Scalar.T.UnixMilli(), Value: result.Scalar.V}, wire.QueryMetadata{}), nil
	}
}

// alignToStep floors t to a multiple of step in milliseconds since the epoch;
// an instant query (step zero) keeps its time.
func queryAlignToStep(t time.Time, step time.Duration) time.Time {
	ms := step.Milliseconds()
	if ms <= 0 {
		return t
	}
	return time.UnixMilli(t.UnixMilli() / ms * ms)
}

// queryRange is a range aggregation of the query and, when its direct parent
// is sum by (...), that grouping: the source may then pre-sum series by it.
type queryRange struct {
	expr  *logql.RangeAggregationExpr
	sumBy *logql.Grouping
}

func queryCollectRanges(expr logql.Expr, sumBy *logql.Grouping, out map[*logql.LogSelectorExpr]queryRange) {
	switch e := expr.(type) {
	case *logql.RangeAggregationExpr:
		out[e.Left] = queryRange{expr: e, sumBy: sumBy}
	case *logql.VectorAggregationExpr:
		var inner *logql.Grouping
		if e.Op == logql.VectorSum && (e.Grouping == nil || !e.Grouping.Without) {
			inner = &logql.Grouping{}
			if e.Grouping != nil {
				inner = e.Grouping
			}
		}
		queryCollectRanges(e.Left, inner, out)
	case *logql.BinOpExpr:
		queryCollectRanges(e.Left, nil, out)
		queryCollectRanges(e.Right, nil, out)
	}
}

// querySource is the engine.Source of one request: Graylog's aggregate when
// translate plans it, otherwise exact row counts under the scan limit.
type querySource struct {
	api    *queryAPI
	login  string
	start  time.Time
	end    time.Time
	step   time.Duration
	ranges map[*logql.LogSelectorExpr]queryRange
	// budget is shared by every range aggregation of the query.
	budget *queryBudget

	loaded bool
	model  translate.Model
}

func (s *querySource) Buckets(ctx context.Context, req engine.BucketRequest) (engine.Buckets, error) {
	out := engine.Buckets{Start: req.Start, Width: req.Width}
	rng, ok := s.ranges[req.Selector]
	if !ok {
		return out, errors.New("metric source: range aggregation not found in the query")
	}
	if !s.loaded {
		model, err := s.api.userModel(ctx, s.login)
		if err != nil {
			return out, err
		}
		s.model, s.loaded = model, true
	}
	plan, err := s.model.Plan(req.Selector)
	if err != nil || plan.Empty {
		return out, err
	}
	grouping := rng.sumBy
	if rng.expr.Op == logql.RangeAbsentOverTime {
		// absence needs only whether a window is occupied.
		grouping = &logql.Grouping{}
	}
	mp, err := s.model.PlanMetric(plan, rng.expr, grouping, s.start, s.end, s.step, s.api.limits)
	if err != nil {
		return out, err
	}
	counted := false
	if !mp.UseRows {
		out.Series, counted, err = s.aggregate(ctx, req, plan, mp, rng)
	}
	if err == nil && !counted {
		out.Series, err = s.rows(ctx, req, plan, mp, rng)
	}
	if errors.Is(err, graylog.ErrForbidden) {
		return engine.Buckets{Start: req.Start, Width: req.Width}, nil
	}
	return out, err
}

// queryAccumulator builds the bucket series of one request.
type queryAccumulator struct {
	req    engine.BucketRequest
	series map[string]*engine.BucketSeries
}

func (acc *queryAccumulator) add(labels engine.Labels, bucket int, count, bytes float64) error {
	key := queryLabelsKey(labels)
	s, ok := acc.series[key]
	if !ok {
		if (len(acc.series)+1)*acc.req.Count > queryMaxCells {
			return errTooManySeries
		}
		s = &engine.BucketSeries{Labels: labels, Values: make([]float64, acc.req.Count)}
		if acc.req.Measure == engine.MeasureBytes {
			s.Counts = make([]float64, acc.req.Count)
		}
		acc.series[key] = s
	}
	if acc.req.Measure == engine.MeasureBytes {
		s.Values[bucket] += bytes
		s.Counts[bucket] += count
	} else {
		s.Values[bucket] += count
	}
	return nil
}

func (acc *queryAccumulator) result() []engine.BucketSeries {
	out := make([]engine.BucketSeries, 0, len(acc.series))
	for _, key := range slices.Sorted(maps.Keys(acc.series)) {
		out = append(out, *acc.series[key])
	}
	return out
}

// rows counts every matching row into the left-open buckets of req. A row
// outside every evaluation window (step above range) is skipped before the
// pipeline runs, so it can neither count nor fail the query, as in Loki.
func (s *querySource) rows(ctx context.Context, req engine.BucketRequest, plan translate.Plan, mp translate.MetricPlan, rng queryRange) ([]engine.BucketSeries, error) {
	if err := mp.CheckBuckets(req.Count); err != nil {
		return nil, err
	}
	total := time.Duration(req.Count) * req.Width
	end := req.Start.Add(total)
	search := graylog.MessagesRequest{
		Query:   plan.Query,
		Streams: plan.Streams,
		// (start, end] on millisecond timestamps is [floor(start)+1ms, floor(end)+1ms).
		Timerange: graylog.Timerange{
			From: req.Start.Truncate(time.Millisecond).Add(time.Millisecond),
			To:   end.Truncate(time.Millisecond).Add(time.Millisecond),
		},
	}
	// the engine reads windows of perWindow buckets every stride buckets.
	perWindow, stride := int(rng.expr.Range/req.Width), 0
	if s.step > 0 && req.Count > perWindow {
		stride = int(s.step / req.Width)
	}
	acc := &queryAccumulator{req: req, series: map[string]*engine.BucketSeries{}}
	scan, err := s.api.scanMessages(ctx, s.login, s.model, search, true, s.budget, func(entry *translate.Entry) (bool, error) {
		offset := time.Unix(0, entry.TimestampNanos).Sub(req.Start)
		if offset <= 0 || offset > total {
			return true, nil
		}
		bucket := int((offset - 1) / req.Width)
		if stride > perWindow && bucket%stride >= perWindow {
			return true, nil
		}
		if !plan.Apply(entry) {
			return true, nil
		}
		// graylog_stream is no label of an entry: grouping by it counts the
		// entry once under each title.
		titles := []string{""}
		if rng.sumBy != nil && slices.Contains(rng.sumBy.Labels, "graylog_stream") {
			if titles = streamTitles(plan, entry); len(titles) == 0 {
				return true, nil
			}
		}
		labels := queryEntryLabels(entry)
		if kind := labels["__error__"]; kind != "" {
			return false, &queryPipelineError{kind: kind, labels: labels}
		}
		switch {
		case rng.expr.Op == logql.RangeAbsentOverTime:
			// absence needs only whether a bucket is occupied: one series, so
			// distinct message ids cannot reach the series limit.
			labels = engine.Labels{}
		case rng.sumBy != nil:
			labels = queryProjectLabels(labels, rng.sumBy.Labels)
		}
		for _, title := range titles {
			if title != "" {
				labels = maps.Clone(labels)
				labels["graylog_stream"] = title
			}
			if err := acc.add(labels, bucket, 1, float64(entry.AccountedBytes)); err != nil {
				return false, err
			}
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	if scan.exceeded {
		return nil, mp.CheckScan(s.budget.limit + 1)
	}
	if scan.truncated {
		return nil, &translate.LimitError{Limit: "Graylog result window (rows sharing one millisecond)", Maximum: s.api.tieWindow}
	}
	if scan.narrowed {
		return nil, queryNarrowedError(scan.requested, scan.effective)
	}
	return acc.result(), nil
}

// aggregate counts the windows of req with Graylog's histogram. ok is false
// when only the rows can answer.
func (s *querySource) aggregate(ctx context.Context, req engine.BucketRequest, plan translate.Plan, mp translate.MetricPlan, rng queryRange) ([]engine.BucketSeries, bool, error) {
	agg, ok, err := newAggregator(ctx, s.api.client, s.login, s.model, plan, mp.Timerange, s.api.limits.MaxBuckets)
	if err != nil || !ok {
		return nil, false, err
	}
	acc := &queryAccumulator{req: req, series: map[string]*engine.BucketSeries{}}
	if mp.Bucket == 0 {
		groups, ok, err := agg.groups(ctx, mp.Timerange, 0, mp.Labels, "")
		if err != nil || !ok {
			return nil, false, err
		}
		for _, group := range groups {
			if err := acc.add(group.labels, 0, float64(group.count), float64(group.bytes)); err != nil {
				return nil, false, err
			}
		}
		return acc.result(), true, nil
	}
	start, width := req.Start.Truncate(time.Millisecond), req.Width
	// the engine reads windows of perWindow buckets every stride buckets.
	perWindow, stride := int(rng.expr.Range/width), int(s.step/width)
	add := func(group aggregateGroup, bucket int, sign float64) error {
		if bucket < 0 || bucket >= req.Count || (stride > perWindow && bucket%stride >= perWindow) {
			return nil
		}
		return acc.add(group.labels, bucket, sign*float64(group.count), sign*float64(group.bytes))
	}
	// the rows on the bounds between buckets are read first: a row that arrives
	// before the histogram is read is then missing from no bucket.
	if mp.Edges {
		for from := 1; from < req.Count; from += maxClauses {
			var stamps []string
			for i := from; i < min(from+maxClauses, req.Count); i++ {
				stamps = append(stamps, start.Add(time.Duration(i)*width).UTC().Format(`"2006-01-02 15:04:05.000"`))
			}
			groups, ok, err := agg.groups(ctx, mp.Timerange, mp.Bucket, mp.Labels, "timestamp:("+strings.Join(stamps, " OR ")+")")
			if err != nil || !ok {
				return nil, false, err
			}
			for _, group := range groups {
				bucket := int(group.stamp.Sub(start) / width)
				if err := errors.Join(add(group, bucket-1, 1), add(group, bucket, -1)); err != nil {
					return nil, false, err
				}
			}
		}
	}
	groups, ok, err := agg.groups(ctx, mp.Timerange, mp.Bucket, mp.Labels, "")
	if err != nil || !ok {
		return nil, false, err
	}
	for _, group := range groups {
		offset := group.stamp.Sub(start)
		if !mp.Edges {
			offset -= time.Millisecond
		}
		// the last millisecond of the last window starts a bucket of its own.
		if err := add(group, min(int(offset/width), req.Count-1), 1); err != nil {
			return nil, false, err
		}
	}
	return acc.result(), true, nil
}

// queryNarrowedText names a range Graylog searched instead of the requested one.
func queryNarrowedText(requested, effective graylog.Timerange) string {
	format := func(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
	return fmt.Sprintf("searched %s to %s instead of the requested %s to %s",
		format(effective.From), format(effective.To), format(requested.From), format(requested.To))
}

// queryNarrowedError refuses a metric over a time range Graylog did not
// search as requested, which would undercount or report a false absence.
func queryNarrowedError(requested, effective graylog.Timerange) error {
	return &translate.QueryError{Message: "Graylog " + queryNarrowedText(requested, effective) + "; the metric would be incomplete"}
}

// queryEntryLabels is the label set of an entry in a metric query: stream
// labels, structured metadata and parsed labels, as Loki groups samples.
func queryEntryLabels(entry *translate.Entry) engine.Labels {
	labels := make(engine.Labels, len(entry.Labels)+len(entry.StructuredMetadata)+len(entry.Parsed))
	maps.Copy(labels, entry.Labels)
	maps.Copy(labels, entry.StructuredMetadata)
	maps.Copy(labels, entry.Parsed)
	return labels
}

// projectLabels keeps the named labels that have a value.
func queryProjectLabels(labels engine.Labels, names []string) engine.Labels {
	out := make(engine.Labels, len(names))
	for _, name := range names {
		if value := labels[name]; value != "" {
			out[name] = value
		}
	}
	return out
}

// queryPipelineError is Loki's refusal of a metric over entries that carry
// __error__ after the pipeline.
type queryPipelineError struct {
	kind   string
	labels engine.Labels
}

func (e *queryPipelineError) Error() string {
	parts := make([]string, 0, len(e.labels))
	for _, name := range slices.Sorted(maps.Keys(e.labels)) {
		parts = append(parts, name+"="+strconv.Quote(e.labels[name]))
	}
	return fmt.Sprintf("pipeline error: '%s' for series: '{%s}'.\n"+
		"Use a label filter to intentionally skip this error. (e.g | __error__!=\"%s\").\n"+
		"To skip all potential errors you can match empty errors.(e.g __error__=\"\")\n"+
		"The label filter can also be specified after unwrap. (e.g | unwrap latency | __error__=\"\" )\n",
		e.kind, strings.Join(parts, ", "), e.kind)
}
