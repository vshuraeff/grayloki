package translate

import (
	"fmt"
	"math"
	"slices"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/logql"
)

type Limits struct {
	ScanLimit  int
	MaxBuckets int
}

type LimitError struct {
	Limit   string
	Maximum int
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("metric query exceeds %s=%d", e.Limit, e.Maximum)
}

// MetricPlan says how one range aggregation is computed. With UseRows every
// matching row is read. Otherwise Graylog counts them in buckets of Bucket, or
// in one total when Bucket is zero.
type MetricPlan struct {
	UseRows bool
	Bucket  time.Duration
	// Edges is set when Graylog's buckets start on the window bounds. Its
	// buckets are [from,to) and Loki's windows (from,to], so a row exactly on a
	// bound has to move to the bucket before it.
	Edges     bool
	Timerange graylog.Timerange
	Labels    []string
	limits    Limits
}

func (p MetricPlan) CheckScan(scanned int) error {
	if p.limits.ScanLimit > 0 && scanned > p.limits.ScanLimit {
		return &LimitError{Limit: "GRAYLOKI_SCAN_LIMIT", Maximum: p.limits.ScanLimit}
	}
	return nil
}

func (p MetricPlan) CheckBuckets(count int) error {
	if p.limits.MaxBuckets > 0 && count > p.limits.MaxBuckets {
		return &LimitError{Limit: "GRAYLOKI_MAX_BUCKETS", Maximum: p.limits.MaxBuckets}
	}
	return nil
}

func (m Model) PlanMetric(plan Plan, expr *logql.RangeAggregationExpr, grouping *logql.Grouping, start, end time.Time, step time.Duration, limits Limits) (MetricPlan, error) {
	if expr == nil || expr.Range <= 0 || expr.Offset == time.Duration(math.MinInt64) ||
		end.Before(start) || step < 0 || (step == 0 && !start.Equal(end)) {
		return MetricPlan{}, &QueryError{Message: "invalid metric query window or step"}
	}
	if step == 0 {
		step = expr.Range
	}
	switch expr.Op {
	case logql.RangeCountOverTime, logql.RangeRate, logql.RangeAbsentOverTime, logql.RangeBytesOverTime, logql.RangeBytesRate:
	default:
		return MetricPlan{}, &QueryError{Message: "unsupported range operation " + string(expr.Op)}
	}
	if plan.Empty {
		return MetricPlan{}, nil
	}

	span := end.Sub(start) / step * step
	first := start.Add(-expr.Offset - expr.Range).Truncate(time.Millisecond)
	last := start.Add(-expr.Offset).Add(span).Truncate(time.Millisecond)
	// Graylog's absolute bounds are [from,to) at millisecond precision.
	result := MetricPlan{
		UseRows:   true,
		Timerange: graylog.Timerange{From: first.Add(time.Millisecond), To: last.Add(time.Millisecond)},
		limits:    limits,
	}
	if grouping == nil {
		grouping = expr.Grouping
	}
	bytes := expr.Op == logql.RangeBytesOverTime || expr.Op == logql.RangeBytesRate
	if plan.Exact && !(bytes && plan.rewritten) && grouping != nil && !grouping.Without && m.CanGroup(plan, grouping.Labels) {
		result.Labels = grouping.Labels
		if span == 0 {
			result.UseRows = false
		} else if bucket := gcd(gcd(step, expr.Range), expr.Offset); bucket%time.Second == 0 {
			phase := first.UnixMilli() % bucket.Milliseconds()
			result.Bucket = bucket
			result.Edges = phase == 0
			result.UseRows = !result.Edges && phase != bucket.Milliseconds()-1
		}
	}
	if limits.MaxBuckets > 0 {
		tooMany := int64(span/step) >= int64(limits.MaxBuckets)
		if !result.UseRows && result.Bucket > 0 {
			tooMany = tooMany || int64(last.Sub(first)/result.Bucket) > int64(limits.MaxBuckets)
		}
		if tooMany {
			return MetricPlan{}, &LimitError{Limit: "GRAYLOKI_MAX_BUCKETS", Maximum: limits.MaxBuckets}
		}
	}
	return result, nil
}

// GroupField is the Graylog field whose terms give the values of an entry
// label: a stream label, graylog_stream, or the structured metadata of a single
// field. field is empty when none of the user's messages has the label's field;
// ok is false when only the rows tell.
func (m Model) GroupField(name string) (field string, ok bool) {
	switch name {
	case "level", detectedLevel:
		return "level", true
	case streamLabel:
		return "streams", true
	}
	field, label := m.labelField(name)
	if !label {
		if fields := m.metadataFields(name); len(fields) == 1 {
			field = fields[0]
		}
	} else if field != "" && field != "source" && !slices.ContainsFunc(m.FieldTypes, func(info graylog.FieldType) bool { return info.Name == field }) {
		return "", true
	}
	kind := m.searchKind(field)
	return field, safeField(field) && (kind == keywordSearch || kind == integerSearch)
}

// CanGroup reports whether an aggregate can group the rows of plan by every one
// of names.
func (m Model) CanGroup(plan Plan, names []string) bool {
	return !slices.ContainsFunc(names, func(name string) bool {
		_, ok := m.GroupField(name)
		return !ok || (plan.groupable != nil && !plan.groupable[name])
	})
}

// Group translates the cells of an aggregate group, nil for an absent field,
// into the labels that its rows show.
func (m Model) Group(names []string, cells map[string]any) (map[string]string, error) {
	schema := []graylog.Column{{Field: "timestamp"}, {Field: "message"}}
	row := []any{"1970-01-01T00:00:00Z", ""}
	for field, value := range cells {
		schema = append(schema, graylog.Column{Field: field})
		row = append(row, value)
	}
	entry, err := m.Entry(graylog.TabularResponse{Schema: schema}, row)
	if err != nil {
		return nil, err
	}
	labels := make(map[string]string, len(names))
	for _, name := range names {
		value := entry.Label(name)
		if name == streamLabel {
			value = text(cells["streams"])
		}
		if value != "" {
			labels[name] = value
		}
	}
	return labels, nil
}

func gcd(a, b time.Duration) time.Duration {
	for b != 0 {
		a, b = b, a%b
	}
	if a < 0 {
		return -a
	}
	return a
}
