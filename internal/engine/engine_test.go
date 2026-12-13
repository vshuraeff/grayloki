package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"grayloki/internal/logql"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func at(sec float64) time.Time { return t0.Add(time.Duration(sec * float64(time.Second))) }

type event struct {
	labels Labels
	sec    float64
	bytes  float64
}

// fakeSource buckets events with the documented (start, start+width]
// convention and records every request.
type fakeSource struct {
	events   []event
	requests []BucketRequest
	err      error
	mutate   func(*Buckets)
}

func (f *fakeSource) Buckets(_ context.Context, req BucketRequest) (Buckets, error) {
	f.requests = append(f.requests, req)
	if f.err != nil {
		return Buckets{}, f.err
	}
	byKey := map[string]*BucketSeries{}
	var order []string
	for _, ev := range f.events {
		key := ev.labels.key()
		s, ok := byKey[key]
		if !ok {
			s = &BucketSeries{Labels: ev.labels, Values: make([]float64, req.Count)}
			if req.Measure == MeasureBytes {
				s.Counts = make([]float64, req.Count)
			}
			byKey[key] = s
			order = append(order, key)
		}
		d := at(ev.sec).Sub(req.Start)
		if d <= 0 {
			continue
		}
		i := int((d - 1) / req.Width)
		if i >= req.Count {
			continue
		}
		if req.Measure == MeasureBytes {
			s.Values[i] += ev.bytes
			s.Counts[i]++
		} else {
			s.Values[i]++
		}
	}
	out := Buckets{Start: req.Start, Width: req.Width}
	for _, key := range order {
		out.Series = append(out.Series, *byKey[key])
	}
	if f.mutate != nil {
		f.mutate(&out)
	}
	return out, nil
}

func lbl(kv ...string) Labels {
	l := Labels{}
	for i := 0; i < len(kv); i += 2 {
		l[kv[i]] = kv[i+1]
	}
	return l
}

func fmtLabels(l Labels) string {
	names := make([]string, 0, len(l))
	for n := range l {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = n + "=" + strconv.Quote(l[n])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func fmtSample(s Sample) string {
	v := "NaN"
	if !math.IsNaN(s.V) {
		v = strconv.FormatFloat(s.V, 'g', -1, 64)
	}
	return strconv.FormatFloat(s.T.Sub(t0).Seconds(), 'g', -1, 64) + ":" + v
}

// render writes a result as one line per series, times in seconds after t0.
func render(r Result) string {
	var lines []string
	switch r.Type {
	case ResultScalar:
		lines = append(lines, "scalar "+fmtSample(r.Scalar))
	case ResultVector:
		for _, s := range r.Vector {
			lines = append(lines, fmtLabels(s.Metric)+" "+fmtSample(s.Sample))
		}
	case ResultMatrix:
		for _, s := range r.Matrix {
			parts := []string{fmtLabels(s.Metric)}
			for _, p := range s.Samples {
				parts = append(parts, fmtSample(p))
			}
			lines = append(lines, strings.Join(parts, " "))
		}
	}
	return strings.Join(lines, "\n")
}

// lines turns the \n markers of an expectation into line breaks.
func lines(s string) string { return strings.ReplaceAll(s, `\n`, "\n") }

func eval(t *testing.T, query string, startSec, endSec float64, step time.Duration, src Source) Result {
	t.Helper()
	expr, err := logql.ParseExpr(query)
	if err != nil {
		t.Fatalf("parse %q: %v", query, err)
	}
	res, err := Evaluate(t.Context(), expr, at(startSec), at(endSec), step, src)
	if err != nil {
		t.Fatalf("evaluate %q: %v", query, err)
	}
	return res
}

func TestVectorLiterals(t *testing.T) {
	tests := []struct {
		name       string
		query      string
		start, end float64
		step       time.Duration
		want       string
	}{
		{"vector plus vector instant", "vector(1)+vector(1)", 0, 0, 0, "{} 0:2"},
		{"vector plus vector range", "vector(1)+vector(1)", 0, 2, time.Second, "{} 0:2 1:2 2:2"},
		{"scalar instant", "5", 7, 7, 0, "scalar 7:5"},
		{"scalar range", "5", 0, 2, time.Second, "{} 0:5 1:5 2:5"},
		{"folded literals", "2 * 3", 0, 0, 0, "scalar 0:6"},
		{"vector as instant", "vector(3)", 0, 0, 0, "{} 0:3"},
		{"vector times number", "vector(3) * 2", 0, 0, 0, "{} 0:6"},
		{"number minus vector", "10 - vector(3)", 0, 0, 0, "{} 0:7"},
		{"number power vector", "2 ^ vector(3)", 0, 0, 0, "{} 0:8"},
		{"vector modulo", "vector(7) % 4", 0, 0, 0, "{} 0:3"},
		{"divide by zero is NaN", "vector(1) / 0", 0, 0, 0, "{} 0:NaN"},
		{"comparison filters", "vector(2) > 1", 0, 0, 0, "{} 0:2"},
		{"comparison drops", "vector(1) > 1", 0, 0, 0, ""},
		{"comparison bool", "vector(1) > bool 1", 0, 0, 0, "{} 0:0"},
		{"bool equal", "vector(1) == bool 1", 0, 0, 0, "{} 0:1"},
		{"sum of vector", "sum(vector(3))", 0, 0, 0, "{} 0:3"},
		{"count of vector", "count(vector(3))", 0, 0, 0, "{} 0:1"},
		{"vector or vector", "vector(1) or vector(2)", 0, 0, 0, "{} 0:1"},
		{"vector and vector", "vector(1) and vector(2)", 0, 0, 0, "{} 0:1"},
		{"vector unless vector", "vector(1) unless vector(2)", 0, 0, 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := render(eval(t, tt.query, tt.start, tt.end, tt.step, &fakeSource{}))
			if got != lines(tt.want) {
				t.Errorf("got\n%s\nwant\n%s", got, lines(tt.want))
			}
		})
	}
}

var web = lbl("service", "web")
var db = lbl("service", "db")

func windowEvents() []event {
	return []event{
		{web, 10, 10}, {web, 20, 20}, {web, 30, 30}, {db, 15, 5},
	}
}

func TestRangeAggregations(t *testing.T) {
	const all = `{service=~".+"}`
	tests := []struct {
		name       string
		query      string
		start, end float64
		step       time.Duration
		want       string
	}{
		{"window is left open and right closed", "count_over_time(" + all + "[20s])", 30, 30, 0,
			`{service="db"} 30:1\n{service="web"} 30:2`},
		{"event at window start is excluded", "count_over_time(" + all + "[20s])", 40, 40, 0, `{service="web"} 40:1`},
		{"event at evaluation time is included", "count_over_time(" + all + "[20s])", 10, 10, 0, `{service="web"} 10:1`},
		{"empty window has no series", "count_over_time(" + all + "[20s])", 50, 50, 0, ""},
		{"rate divides by range seconds", "rate(" + all + "[20s])", 30, 30, 0,
			`{service="db"} 30:0.05\n{service="web"} 30:0.1`},
		{"bytes_over_time", "bytes_over_time(" + all + "[20s])", 30, 30, 0,
			`{service="db"} 30:5\n{service="web"} 30:50`},
		{"bytes_rate", "bytes_rate(" + all + "[20s])", 30, 30, 0,
			`{service="db"} 30:0.25\n{service="web"} 30:2.5`},
		{"offset shifts the window", "count_over_time(" + all + "[20s] offset 10s)", 40, 40, 0,
			`{service="db"} 40:1\n{service="web"} 40:2`},
		{"range query omits empty steps", "count_over_time(" + all + "[20s])", 10, 50, 10 * time.Second,
			`{service="db"} 20:1 30:1\n{service="web"} 10:1 20:2 30:2 40:1`},
		{"step larger than range", "count_over_time(" + all + "[5s])", 10, 30, 10 * time.Second,
			`{service="web"} 10:1 20:1 30:1`},
		{"step not a multiple of range", "count_over_time(" + all + "[20s])", 10, 40, 15 * time.Second,
			`{service="db"} 25:1\n{service="web"} 10:1 25:2 40:1`},
		{"absent at an empty window", "absent_over_time({service=\"web\"}[20s])", 50, 50, 0, `{service="web"} 50:1`},
		{"absent with data", "absent_over_time({service=\"web\"}[20s])", 40, 40, 0, ""},
		{"absent range", "absent_over_time({service=\"web\"}[20s])", 10, 50, 10 * time.Second, `{service="web"} 50:1`},
		{"absent labels are the equality matchers", "absent_over_time({service=\"web\", level=~\"x\", host!=\"h\"}[10s])", 100, 100, 0, `{service="web"} 100:1`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := render(eval(t, tt.query, tt.start, tt.end, tt.step, &fakeSource{events: windowEvents()}))
			if got != lines(tt.want) {
				t.Errorf("got\n%s\nwant\n%s", got, lines(tt.want))
			}
		})
	}
}

func TestZeroByteEntriesOccupyTheirWindow(t *testing.T) {
	src := &fakeSource{events: []event{{web, 10, 0}, {web, 30, 5}}}
	tests := []struct{ query, want string }{
		{"bytes_over_time({a=\"b\"}[10s])", `{service="web"} 10:0 30:5`},
		{"bytes_rate({a=\"b\"}[10s])", `{service="web"} 10:0 30:0.5`},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			if got := render(eval(t, tt.query, 10, 40, 10*time.Second, src)); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUnwrappedRangeAggregationsAreRejected(t *testing.T) {
	for _, query := range []string{
		`rate({a="b"} | unwrap x [1m])`,
		`absent_over_time({a="b"} | unwrap x [1m])`,
		`sum_over_time({a="b"} | unwrap x [1m])`,
		`sum(rate({a="b"} | unwrap x [1m]))`,
	} {
		t.Run(query, func(t *testing.T) {
			expr, err := logql.ParseExpr(query)
			if err != nil {
				t.Fatal(err)
			}
			src := &fakeSource{events: windowEvents()}
			_, err = Evaluate(t.Context(), expr, at(30), at(30), 0, src)
			if !isQueryError(err) || !strings.Contains(err.Error(), "unwrapped range aggregations are not supported") {
				t.Errorf("got %v", err)
			}
			if len(src.requests) != 0 {
				t.Errorf("source called %d times", len(src.requests))
			}
		})
	}
}

func TestGroupingWithoutDropsTheMetricName(t *testing.T) {
	in := lbl("__name__", "m", "a", "1", "b", "2")
	got := groupLabels(&logql.Grouping{Without: true, Labels: []string{"b"}}, in)
	if fmtLabels(got) != fmtLabels(lbl("a", "1")) {
		t.Errorf("got %v", got)
	}
	got = groupLabels(&logql.Grouping{Labels: []string{"a", "__name__"}}, in)
	if fmtLabels(got) != fmtLabels(lbl("__name__", "m", "a", "1")) {
		t.Errorf("by keeps named labels: got %v", got)
	}
}

func TestEmptySource(t *testing.T) {
	src := &fakeSource{}
	if got := render(eval(t, `count_over_time({a="b"}[1m])`, 0, 60, 30*time.Second, src)); got != "" {
		t.Errorf("count_over_time over nothing: %q", got)
	}
	if got := render(eval(t, `sum(rate({a="b"}[1m]))`, 0, 0, 0, src)); got != "" {
		t.Errorf("sum over nothing: %q", got)
	}
	if got := render(eval(t, `absent_over_time({a="b"}[1m])`, 0, 60, 30*time.Second, src)); got != `{a="b"} 0:1 30:1 60:1` {
		t.Errorf("absent over nothing: %q", got)
	}
	res := eval(t, `count_over_time({a="b"}[1m])`, 0, 60, 30*time.Second, src)
	if res.Type != ResultMatrix || len(res.Matrix) != 0 {
		t.Errorf("empty range result: %+v", res)
	}
}

func TestBucketRequests(t *testing.T) {
	tests := []struct {
		name       string
		query      string
		start, end float64
		step       time.Duration
		want       BucketRequest
	}{
		{"instant is one bucket", `count_over_time({a="b"}[20s] offset 10s)`, 40, 40, 0,
			BucketRequest{Start: at(10), Width: 20 * time.Second, Count: 1}},
		{"range uses the gcd", `count_over_time({a="b"}[20s])`, 10, 50, 10 * time.Second,
			BucketRequest{Start: at(-10), Width: 10 * time.Second, Count: 6}},
		{"five minutes at one second", `rate({a="b"}[5m])`, 0, 600, time.Second,
			BucketRequest{Start: at(-300), Width: time.Second, Count: 900}},
		{"bytes measure", `bytes_rate({a="b"}[1m])`, 0, 0, 0,
			BucketRequest{Measure: MeasureBytes, Start: at(-60), Width: time.Minute, Count: 1}},
		{"single step range", `count_over_time({a="b"}[1m])`, 0, 5, 10 * time.Second,
			BucketRequest{Start: at(-60), Width: time.Minute, Count: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := &fakeSource{}
			eval(t, tt.query, tt.start, tt.end, tt.step, src)
			if len(src.requests) != 1 {
				t.Fatalf("got %d requests", len(src.requests))
			}
			got := src.requests[0]
			if got.Selector == nil || len(got.Selector.Matchers) != 1 {
				t.Errorf("selector not passed: %+v", got.Selector)
			}
			got.Selector = nil
			if !got.Start.Equal(tt.want.Start) || got.Width != tt.want.Width || got.Count != tt.want.Count || got.Measure != tt.want.Measure {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestFiveMinuteWindowsAtOneSecondSteps checks every step of a long window
// run against a direct count over the events.
func TestFiveMinuteWindowsAtOneSecondSteps(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var events []event
	for range 400 {
		events = append(events, event{labels: web, sec: float64(rng.IntN(1200)), bytes: float64(1 + rng.IntN(9))})
	}
	for range 150 {
		events = append(events, event{labels: db, sec: float64(300 + rng.IntN(400)), bytes: 1})
	}
	const start, end = 360, 960
	for _, tt := range []struct {
		query string
		value func(count, bytes float64) float64
	}{
		{`count_over_time({a="b"}[5m])`, func(c, _ float64) float64 { return c }},
		{`rate({a="b"}[5m])`, func(c, _ float64) float64 { return c / 300 }},
		{`bytes_over_time({a="b"}[5m])`, func(_, b float64) float64 { return b }},
		{`bytes_rate({a="b"}[5m])`, func(_, b float64) float64 { return b / 300 }},
	} {
		t.Run(tt.query, func(t *testing.T) {
			res := eval(t, tt.query, start, end, time.Second, &fakeSource{events: events})
			if len(res.Matrix) != 2 {
				t.Fatalf("got %d series", len(res.Matrix))
			}
			for _, series := range res.Matrix {
				present := map[time.Time]float64{}
				for _, s := range series.Samples {
					present[s.T] = s.V
				}
				for sec := start; sec <= end; sec++ {
					var count, bytes float64
					for _, ev := range events {
						if ev.labels.key() == series.Metric.key() && ev.sec > float64(sec-300) && ev.sec <= float64(sec) {
							count++
							bytes += ev.bytes
						}
					}
					got, ok := present[at(float64(sec))]
					if count == 0 {
						if ok {
							t.Fatalf("%v at %d: sample %v for an empty window", series.Metric, sec, got)
						}
						continue
					}
					if want := tt.value(count, bytes); !ok || math.Abs(got-want) > 1e-9 {
						t.Fatalf("%v at %d: got %v (present %v), want %v", series.Metric, sec, got, ok, want)
					}
				}
			}
		})
	}
}

func aggEvents() []event {
	var evs []event
	add := func(l Labels, n int) {
		for range n {
			evs = append(evs, event{labels: l, sec: 95})
		}
	}
	add(lbl("svc", "a", "lvl", "x"), 3)
	add(lbl("svc", "a", "lvl", "y"), 1)
	add(lbl("svc", "b", "lvl", "x"), 5)
	return evs
}

func TestVectorAggregations(t *testing.T) {
	const x = `count_over_time({a="b"}[10s])`
	tests := []struct {
		name  string
		query string
		want  string
	}{
		{"sum", "sum(" + x + ")", "{} 100:9"},
		{"sum by", "sum by (svc) (" + x + ")", `{svc="a"} 100:4\n{svc="b"} 100:5`},
		{"sum without", "sum without (lvl) (" + x + ")", `{svc="a"} 100:4\n{svc="b"} 100:5`},
		{"sum by a missing label", "sum by (nope) (" + x + ")", "{} 100:9"},
		{"count", "count(" + x + ")", "{} 100:3"},
		{"count by", "count by (svc) (" + x + ")", `{svc="a"} 100:2\n{svc="b"} 100:1`},
		{"avg by", "avg by (svc) (" + x + ")", `{svc="a"} 100:2\n{svc="b"} 100:5`},
		{"min", "min(" + x + ")", "{} 100:1"},
		{"max", "max(" + x + ")", "{} 100:5"},
		{"max by", "max by (svc) (" + x + ")", `{svc="a"} 100:3\n{svc="b"} 100:5`},
		{"topk keeps original labels", "topk(1, " + x + ")", `{lvl="x",svc="b"} 100:5`},
		{"topk two", "topk(2, " + x + ")", `{lvl="x",svc="a"} 100:3\n{lvl="x",svc="b"} 100:5`},
		{"bottomk two", "bottomk(2, " + x + ")", `{lvl="x",svc="a"} 100:3\n{lvl="y",svc="a"} 100:1`},
		{"topk by", "topk by (svc) (1, " + x + ")", `{lvl="x",svc="a"} 100:3\n{lvl="x",svc="b"} 100:5`},
		{"bottomk by", "bottomk by (svc) (1, " + x + ")", `{lvl="x",svc="b"} 100:5\n{lvl="y",svc="a"} 100:1`},
		{"topk beyond series count", "topk(10, " + x + ")", `{lvl="x",svc="a"} 100:3\n{lvl="x",svc="b"} 100:5\n{lvl="y",svc="a"} 100:1`},
		{"vector of aggregation matches", "sum by (svc) (" + x + ") + sum by (svc) (" + x + ")", `{svc="a"} 100:8\n{svc="b"} 100:10`},
		{"comparison filters", "sum by (svc) (" + x + ") > 4", `{svc="b"} 100:5`},
		{"comparison bool", "sum by (svc) (" + x + ") > bool 4", `{svc="a"} 100:0\n{svc="b"} 100:1`},
		{"scalar multiply", "sum by (svc) (" + x + ") * 2", `{svc="a"} 100:8\n{svc="b"} 100:10`},
		{"scalar on the left", "10 - sum by (svc) (" + x + ")", `{svc="a"} 100:6\n{svc="b"} 100:5`},
		{"labels must match", "sum by (svc) (" + x + ") + sum by (lvl) (" + x + ")", ""},
		{"and", "sum by (svc) (" + x + ") and sum by (svc) (" + x + ") > 4", `{svc="b"} 100:5`},
		{"unless", "sum by (svc) (" + x + ") unless sum by (svc) (" + x + ") > 4", `{svc="a"} 100:4`},
		{"or", "sum by (svc) (" + x + ") > 4 or sum by (svc) (" + x + ")", `{svc="a"} 100:4\n{svc="b"} 100:5`},
		{"or with disjoint labels", "sum by (svc) (" + x + ") or sum by (lvl) (" + x + ")", `{lvl="x"} 100:8\n{lvl="y"} 100:1\n{svc="a"} 100:4\n{svc="b"} 100:5`},
		{"divide vectors", "sum by (svc) (" + x + ") / sum by (svc) (" + x + ")", `{svc="a"} 100:1\n{svc="b"} 100:1`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := render(eval(t, tt.query, 100, 100, 0, &fakeSource{events: aggEvents()}))
			if got != lines(tt.want) {
				t.Errorf("got\n%s\nwant\n%s", got, lines(tt.want))
			}
		})
	}
}

func TestTopKTies(t *testing.T) {
	counts := func(vals ...int) []event {
		var evs []event
		for i, n := range vals {
			for range n {
				evs = append(evs, event{labels: lbl("s", string(rune('a'+i))), sec: 95})
			}
		}
		return evs
	}
	tests := []struct {
		name   string
		query  string
		counts []int
		want   string
	}{
		{"all equal keeps the first seen", "topk(2, count_over_time({a=\"b\"}[10s]))", []int{2, 2, 2}, `{s="a"} 100:2\n{s="b"} 100:2`},
		{"bottomk all equal", "bottomk(2, count_over_time({a=\"b\"}[10s]))", []int{2, 2, 2}, `{s="a"} 100:2\n{s="b"} 100:2`},
		{"a larger value replaces the weakest", "topk(2, count_over_time({a=\"b\"}[10s]))", []int{1, 2, 2, 2}, `{s="b"} 100:2\n{s="c"} 100:2`},
		{"bottomk smaller value replaces", "bottomk(2, count_over_time({a=\"b\"}[10s]))", []int{3, 2, 2, 2}, `{s="b"} 100:2\n{s="c"} 100:2`},
		{"tie at the boundary", "topk(2, count_over_time({a=\"b\"}[10s]))", []int{3, 2, 2}, `{s="a"} 100:3\n{s="b"} 100:2`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := render(eval(t, tt.query, 100, 100, 0, &fakeSource{events: counts(tt.counts...)}))
			if got != lines(tt.want) {
				t.Errorf("got\n%s\nwant\n%s", got, lines(tt.want))
			}
		})
	}
}

func TestTopKWithoutPositiveParam(t *testing.T) {
	vec := vector{{labels: Labels{}, key: "", v: 1}}
	if got := selectK(&logql.VectorAggregationExpr{Op: logql.VectorTopK}, vec); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

func TestTopKNaNIsEvicted(t *testing.T) {
	vec := vector{
		{labels: lbl("s", "a"), key: lbl("s", "a").key(), v: math.NaN()},
		{labels: lbl("s", "b"), key: lbl("s", "b").key(), v: 1},
		{labels: lbl("s", "c"), key: lbl("s", "c").key(), v: 2},
	}
	e := &logql.VectorAggregationExpr{Op: logql.VectorTopK, Param: 2}
	got := selectK(e, vec)
	if len(got) != 2 || got[0].labels["s"] != "b" || got[1].labels["s"] != "c" {
		t.Errorf("got %+v", got)
	}
}

func TestSeriesWithEqualLabelsAreSummed(t *testing.T) {
	src := &fakeSource{events: []event{{web, 5, 1}}, mutate: func(b *Buckets) {
		b.Series = append(b.Series, b.Series[0])
	}}
	if got := render(eval(t, `count_over_time({a="b"}[10s])`, 10, 10, 0, src)); got != `{service="web"} 10:2` {
		t.Errorf("got %q", got)
	}
}

func TestMatrixOfBinaryOperationOverSteps(t *testing.T) {
	// a series that exists at some steps only: the comparison filter drops
	// the steps that fail, leaving gaps in the series.
	src := &fakeSource{events: windowEvents()}
	got := render(eval(t, `count_over_time({a="b"}[20s]) > 1`, 10, 50, 10*time.Second, src))
	if want := `{service="web"} 20:2 30:2`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestAbsentLabels(t *testing.T) {
	m := func(typ logql.MatchType, name, value string) logql.Matcher {
		return logql.Matcher{Type: typ, Name: name, Value: value}
	}
	tests := []struct {
		name string
		in   []logql.Matcher
		want Labels
	}{
		{"equality only", []logql.Matcher{m("=", "a", "1"), m("=", "b", "2")}, lbl("a", "1", "b", "2")},
		{"regexp dropped", []logql.Matcher{m("=", "a", "1"), m("=~", "b", "2")}, lbl("a", "1")},
		{"repeated name dropped", []logql.Matcher{m("=", "a", "1"), m("=", "a", "2")}, Labels{}},
		{"equality then not-equal on the same name", []logql.Matcher{m("=", "a", "1"), m("!=", "a", "2")}, Labels{}},
		{"empty value is no label", []logql.Matcher{m("=", "service", "x"), m("=", "region", "")}, lbl("service", "x")},
		{"metric name dropped", []logql.Matcher{m("=", "service", "x"), m("=", "__name__", "metric")}, lbl("service", "x")},
		{"all three", []logql.Matcher{m("=", "service", "x"), m("=", "region", ""), m("=", "__name__", "metric")}, lbl("service", "x")},
		{"none", nil, Labels{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := absentLabels(tt.in); fmtLabels(got) != fmtLabels(tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestErrors(t *testing.T) {
	sentinel := errors.New("source down")
	tests := []struct {
		name       string
		query      string
		start, end float64
		step       time.Duration
		src        *fakeSource
		check      func(error) bool
	}{
		{"log selector", `{a="b"}`, 0, 0, 0, &fakeSource{}, isQueryError},
		{"zero step on a range", `count_over_time({a="b"}[1m])`, 0, 10, 0, &fakeSource{}, isQueryError},
		{"negative step", `count_over_time({a="b"}[1m])`, 0, 10, -time.Second, &fakeSource{}, isQueryError},
		{"end before start", `count_over_time({a="b"}[1m])`, 10, 0, time.Second, &fakeSource{}, isQueryError},
		{"too many steps", `count_over_time({a="b"}[1m])`, 0, MaxSteps, time.Second, &fakeSource{}, isQueryError},
		{"sum_over_time", `sum_over_time({a="b"} | unwrap x [1m])`, 0, 0, 0, &fakeSource{}, isQueryError},
		{"source failure is passed through", `count_over_time({a="b"}[1m])`, 0, 0, 0, &fakeSource{err: sentinel},
			func(err error) bool { return errors.Is(err, sentinel) && !isQueryError(err) }},
		{"source answers the wrong width", `count_over_time({a="b"}[1m])`, 0, 0, 0,
			&fakeSource{mutate: func(b *Buckets) { b.Width = time.Second }}, func(err error) bool { return err != nil && !isQueryError(err) }},
		{"source answers the wrong start", `count_over_time({a="b"}[1m])`, 0, 0, 0,
			&fakeSource{mutate: func(b *Buckets) { b.Start = b.Start.Add(time.Second) }}, func(err error) bool { return err != nil && !isQueryError(err) }},
		{"bytes without entry counts", `bytes_over_time({a="b"}[1m])`, 0, 0, 0,
			&fakeSource{events: []event{{web, -30, 1}}, mutate: func(b *Buckets) { b.Series[0].Counts = nil }},
			func(err error) bool { return err != nil && !isQueryError(err) }},
		{"source answers the wrong count", `count_over_time({a="b"}[1m])`, 0, 0, 0,
			&fakeSource{events: []event{{web, -30, 1}}, mutate: func(b *Buckets) { b.Series[0].Values = nil }},
			func(err error) bool { return err != nil && !isQueryError(err) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr, err := logql.ParseExpr(tt.query)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Evaluate(t.Context(), expr, at(tt.start), at(tt.end), tt.step, tt.src)
			if !tt.check(err) {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestBinaryOperationBetweenNumbersInAHandBuiltTree(t *testing.T) {
	expr := &logql.BinOpExpr{Op: logql.OpAdd, Left: &logql.LiteralExpr{Value: 1}, Right: &logql.LiteralExpr{Value: 2}}
	_, err := Evaluate(t.Context(), expr, at(0), at(0), 0, &fakeSource{})
	if !isQueryError(err) {
		t.Errorf("got %v", err)
	}
}

func TestCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	expr, err := logql.ParseExpr(`sum(count_over_time({a="b"}[1m]))`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Evaluate(ctx, expr, at(0), at(0), 0, &fakeSource{})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func isQueryError(err error) bool {
	var qe *QueryError
	return errors.As(err, &qe)
}

func BenchmarkFiveMinuteWindowsAtOneSecondSteps(b *testing.B) {
	var events []event
	for i := range 3000 {
		events = append(events, event{labels: lbl("s", fmt.Sprint(i%20)), sec: float64(i % 3600), bytes: 1})
	}
	expr, err := logql.ParseExpr(`sum by (s) (rate({a="b"}[5m]))`)
	if err != nil {
		b.Fatal(err)
	}
	src := &fakeSource{events: events}
	for b.Loop() {
		if _, err := Evaluate(b.Context(), expr, at(300), at(3600), time.Second, src); err != nil {
			b.Fatal(err)
		}
	}
}
