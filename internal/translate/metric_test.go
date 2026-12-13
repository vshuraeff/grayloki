package translate

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/logql"
)

func TestMetricRoute(t *testing.T) {
	model := Model{LabelFields: []string{"facility"}, FieldTypes: []graylog.FieldType{keyword("facility")}}
	plan, err := model.Plan(parseSelector(t, `{facility="app"}`))
	if err != nil || !plan.Exact {
		t.Fatalf("expected exact selector, got %+v (%v)", plan, err)
	}
	justBeforeGrid := time.Unix(1800000000, 0).Add(-time.Millisecond)
	byFacility := &logql.Grouping{Labels: []string{"facility"}}
	tests := []struct {
		name     string
		grid     time.Duration
		step     time.Duration
		window   time.Duration
		offset   time.Duration
		grouping *logql.Grouping
		inexact  bool
		rows     bool
		edges    bool
	}{
		{"exact bucket", 0, 6 * time.Second, 10 * time.Second, 4 * time.Second, byFacility, false, false, false},
		{"second-aligned", time.Millisecond, 6 * time.Second, 10 * time.Second, 4 * time.Second, byFacility, false, false, true},
		{"whole second off gcd grid", time.Second, 6 * time.Second, 10 * time.Second, 4 * time.Second, byFacility, false, true, false},
		{"subsecond step", 0, 500 * time.Millisecond, 10 * time.Second, 4 * time.Second, byFacility, false, true, false},
		{"subsecond offset", 0, 6 * time.Second, 10 * time.Second, 500 * time.Millisecond, byFacility, false, true, false},
		{"subsecond window", 0, 6 * time.Second, 7500 * time.Millisecond, 4 * time.Second, byFacility, false, true, false},
		{"without", 0, 6 * time.Second, 10 * time.Second, 4 * time.Second, &logql.Grouping{Without: true}, false, true, false},
		{"derived grouping", 0, 6 * time.Second, 10 * time.Second, 4 * time.Second, &logql.Grouping{Labels: []string{"trace_id"}}, false, true, false},
		{"per-stream result", 0, 6 * time.Second, 10 * time.Second, 4 * time.Second, nil, false, true, false},
		{"pipeline", 0, 6 * time.Second, 10 * time.Second, 4 * time.Second, byFacility, true, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			query := plan
			query.Exact = !tt.inexact
			start := justBeforeGrid.Add(tt.grid)
			end := start.Add(2 * tt.step)
			expr := &logql.RangeAggregationExpr{Op: logql.RangeBytesOverTime, Range: tt.window, Offset: tt.offset}
			planned, err := model.PlanMetric(query, expr, tt.grouping, start, end, tt.step, Limits{MaxBuckets: 20})
			if err != nil {
				t.Fatal(err)
			}
			if planned.UseRows != tt.rows || (!tt.rows && planned.Edges != tt.edges) {
				t.Fatalf("UseRows=%v Edges=%v, want %v %v", planned.UseRows, planned.Edges, tt.rows, tt.edges)
			}
			first, last := start.Add(-tt.offset), end.Add(-tt.offset)
			if !planned.Timerange.From.Equal(first.Add(-tt.window).Add(time.Millisecond)) ||
				!planned.Timerange.To.Equal(last.Add(time.Millisecond)) {
				t.Fatalf("unexpected Graylog bounds %v", planned.Timerange)
			}
			if tt.rows {
				return
			}
			if planned.Bucket != 2*time.Second || !slices.Equal(planned.Labels, []string{"facility"}) {
				t.Fatalf("unexpected aggregate projection: %+v", planned)
			}
		})
	}
}

// a parser adds labels but never replaces one that every entry has, so the
// volume of a parsed query still needs no rows.
func TestGroupingAfterThePipeline(t *testing.T) {
	model := Model{LabelFields: []string{"facility"}, FieldTypes: []graylog.FieldType{typed("level", "long"), keyword("facility"), keyword("trace_id")}}
	for pipeline, want := range map[string][3]bool{
		"":                                    {true, true, true},
		"| json | drop __error__":             {true, false, false},
		`| label_format level="x"`:            {false, false, false},
		"| label_format x=level":              {false, false, false},
		`| label_format x="y" | drop host`:    {true, false, false},
		"| drop level":                        {false, false, false},
		"| drop __error__, __error_details__": {true, true, true},
		"| decolorize":                        {true, true, true},
		"| keep facility":                     {false, false, false},
	} {
		plan, err := model.Plan(parseSelector(t, `{level=~".+"} `+pipeline))
		if err != nil {
			t.Fatal(err)
		}
		for i, names := range [][]string{{"level", "detected_level", "service_name"}, {"level", "facility"}, {"trace_id"}} {
			if got := model.CanGroup(plan, names); got != want[i] {
				t.Errorf("%s: group by %v = %v, want %v", pipeline, names, got, want[i])
			}
		}
	}
}

func TestGroupField(t *testing.T) {
	model := Model{ServiceField: "service", LabelFields: []string{"facility"}, FieldTypes: []graylog.FieldType{
		keyword("service"), keyword("facility"), typed("level", "long"), keyword("trace_id"), typed("status", "long"),
		keyword("a-b"), keyword("a_b"), typed("ratio", "double"), typed("mixed", "compound(long,string)"), keyword("service_name"),
	}}
	if field, ok := (Model{LabelFields: []string{"env"}}).GroupField("env"); field != "" || !ok {
		t.Errorf("a label field that no message has: %q %v, want an always absent label", field, ok)
	}
	for name, want := range map[string]string{
		"service_name": "service", "host": "source", "level": "level", "detected_level": "level", "facility": "facility",
		"graylog_stream": "streams", "trace_id": "trace_id", "status": "status", "service_name_extracted": "service_name",
		"a_b": "", "ratio": "", "mixed": "", "unseen": "", "graylog_streams": "",
	} {
		if got, ok := model.GroupField(name); ok != (want != "") || (ok && got != want) {
			t.Errorf("group field of %s = %q %v, want %q", name, got, ok, want)
		}
	}
	labels, err := model.Group([]string{"level", "service_name", "trace_id"}, map[string]any{"level": "3", "trace_id": "t1"})
	if want := (map[string]string{"level": "error", "service_name": "unknown_service", "trace_id": "t1"}); err != nil || !reflect.DeepEqual(labels, want) {
		t.Fatalf("group labels = %v (%v), want %v", labels, err, want)
	}
}

func TestMetricEndpointRows(t *testing.T) {
	grid := time.Unix(1800000000, 0)
	window := 2 * time.Second
	for _, tt := range []struct {
		name string
		end  time.Time
	}{
		{"second-aligned Grafana grid", grid},
		{"millisecond-shifted grid", grid.Add(-time.Millisecond)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			left := tt.end.Add(-window)
			sourceRows := []time.Time{left, left.Add(time.Millisecond), tt.end, tt.end.Add(time.Millisecond)}
			expr := &logql.RangeAggregationExpr{Op: logql.RangeCountOverTime, Range: window}
			plan, err := (Model{}).PlanMetric(Plan{Exact: true}, expr, &logql.Grouping{}, tt.end, tt.end, 0, Limits{MaxBuckets: 10})
			if err != nil {
				t.Fatal(err)
			}
			if plan.UseRows || plan.Bucket != 0 {
				t.Fatalf("a single window is one total, got %+v", plan)
			}
			var included []time.Time
			for _, stamp := range sourceRows {
				if !stamp.Before(plan.Timerange.From) && stamp.Before(plan.Timerange.To) {
					included = append(included, stamp)
				}
			}
			if !slices.Equal(included, sourceRows[1:3]) {
				t.Fatalf("want no left endpoint row and have right endpoint row, got %v", included)
			}
		})
	}
}

func TestMetricLimits(t *testing.T) {
	start := time.Unix(1800000000, 0)
	limits := Limits{ScanLimit: 3, MaxBuckets: 5}
	expr := &logql.RangeAggregationExpr{Op: logql.RangeCountOverTime, Range: time.Second}
	model := Model{}
	planned, err := model.PlanMetric(Plan{}, expr, nil, start, start.Add(4*time.Second), time.Second, limits)
	if err != nil {
		t.Fatal(err)
	}
	if err := planned.CheckScan(3); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		err  error
		name string
	}{
		{planned.CheckScan(4), "GRAYLOKI_SCAN_LIMIT"},
		{planned.CheckBuckets(6), "GRAYLOKI_MAX_BUCKETS"},
	} {
		var limit *LimitError
		if !errors.As(tt.err, &limit) || limit.Limit != tt.name {
			t.Fatalf("expected %s, got %v", tt.name, tt.err)
		}
	}
	_, err = model.PlanMetric(Plan{}, expr, nil, start, start.Add(5*time.Second), time.Second, limits)
	var limit *LimitError
	if !errors.As(err, &limit) || limit.Limit != "GRAYLOKI_MAX_BUCKETS" {
		t.Fatalf("expected GRAYLOKI_MAX_BUCKETS, got %v", err)
	}
}
