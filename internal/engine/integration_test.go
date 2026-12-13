//go:build integration

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"grayloki/internal/logql"
)

// lokiSource builds buckets from Loki's own counts, count_over_time over one
// bucket width at one-bucket steps, so that only the engine is under test.
type lokiSource struct {
	base   string
	client *http.Client
}

type lokiMatrix struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Values [][2]any          `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

func (l *lokiSource) matrix(ctx context.Context, query string, start, end time.Time, step time.Duration) (lokiMatrix, error) {
	q := url.Values{}
	q.Set("query", query)
	q.Set("start", strconv.FormatInt(start.UnixNano(), 10))
	q.Set("end", strconv.FormatInt(end.UnixNano(), 10))
	q.Set("step", strconv.FormatFloat(step.Seconds(), 'f', -1, 64))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.base+"/loki/api/v1/query_range?"+q.Encode(), nil)
	if err != nil {
		return lokiMatrix{}, err
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return lokiMatrix{}, err
	}
	defer resp.Body.Close()
	var m lokiMatrix
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return lokiMatrix{}, fmt.Errorf("decode %q: %w", query, err)
	}
	if resp.StatusCode != http.StatusOK || m.Data.ResultType != "matrix" {
		return lokiMatrix{}, fmt.Errorf("loki answered %d for %q", resp.StatusCode, query)
	}
	return m, nil
}

func (l *lokiSource) Buckets(ctx context.Context, req BucketRequest) (Buckets, error) {
	if req.Measure != MeasureCount {
		return Buckets{}, fmt.Errorf("lokiSource counts entries only")
	}
	query := fmt.Sprintf("count_over_time(%s[%ds])", req.Selector, int(req.Width.Seconds()))
	var m lokiMatrix
	var err error
	if req.Count == 1 {
		// a one-point range query would be aligned to the width
		m, err = l.instant(ctx, query, req.Start.Add(req.Width))
	} else {
		m, err = l.matrix(ctx, query, req.Start.Add(req.Width), req.Start.Add(time.Duration(req.Count)*req.Width), req.Width)
	}
	if err != nil {
		return Buckets{}, err
	}
	out := Buckets{Start: req.Start, Width: req.Width}
	for _, s := range m.Data.Result {
		bs := BucketSeries{Labels: s.Metric, Values: make([]float64, req.Count)}
		for _, p := range s.Values {
			ms, v, err := decodePoint(p)
			if err != nil {
				return Buckets{}, err
			}
			at := time.UnixMilli(ms)
			i := int(at.Sub(req.Start)/req.Width) - 1
			if i < 0 || i >= req.Count {
				return Buckets{}, fmt.Errorf("loki sample at %v outside the requested buckets", at)
			}
			bs.Values[i] = v
		}
		out.Series = append(out.Series, bs)
	}
	return out, nil
}

// instant runs an instant query and returns its vector as a one-point matrix.
func (l *lokiSource) instant(ctx context.Context, query string, at time.Time) (lokiMatrix, error) {
	q := url.Values{}
	q.Set("query", query)
	q.Set("time", strconv.FormatInt(at.UnixNano(), 10))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.base+"/loki/api/v1/query?"+q.Encode(), nil)
	if err != nil {
		return lokiMatrix{}, err
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return lokiMatrix{}, err
	}
	defer resp.Body.Close()
	var v struct {
		Data struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string `json:"metric"`
				Value  [2]any            `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return lokiMatrix{}, fmt.Errorf("decode %q: %w", query, err)
	}
	if resp.StatusCode != http.StatusOK || v.Data.ResultType != "vector" {
		return lokiMatrix{}, fmt.Errorf("loki answered %d for %q", resp.StatusCode, query)
	}
	var m lokiMatrix
	m.Data.ResultType = "matrix"
	for _, s := range v.Data.Result {
		m.Data.Result = append(m.Data.Result, struct {
			Metric map[string]string `json:"metric"`
			Values [][2]any          `json:"values"`
		}{Metric: s.Metric, Values: [][2]any{s.Value}})
	}
	return m, nil
}

// roundUp returns the first multiple of step at or after t on the Unix clock.
func roundUp(t time.Time, step time.Duration) time.Time {
	n := t.UnixNano()
	return time.Unix(0, (n+int64(step)-1)/int64(step)*int64(step))
}

func seedAnchor(t *testing.T) time.Time {
	t.Helper()
	raw := os.Getenv("GRAYLOKI_SEED_ANCHOR")
	if raw == "" {
		if path := os.Getenv("GRAYLOKI_SEED_ANCHOR_FILE"); path != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Skipf("seed anchor file: %v", err)
			}
			raw = strings.TrimSpace(string(b))
		}
	}
	if raw == "" {
		t.Skip("set GRAYLOKI_SEED_ANCHOR or GRAYLOKI_SEED_ANCHOR_FILE to the lab seed anchor")
	}
	anchor, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		t.Fatalf("seed anchor %q: %v", raw, err)
	}
	return anchor
}

func flatten(m map[string]map[int64]float64) []string {
	var out []string
	for key, points := range m {
		for ts, v := range points {
			out = append(out, fmt.Sprintf("%s@%d=%.9g", key, ts, v))
		}
	}
	sort.Strings(out)
	return out
}

func engineMatrix(res Result) map[string]map[int64]float64 {
	out := map[string]map[int64]float64{}
	for _, s := range res.Matrix {
		points := map[int64]float64{}
		for _, p := range s.Samples {
			points[p.T.UnixMilli()] = p.V
		}
		out[fmtLabels(s.Metric)] = points
	}
	return out
}

// decodePoint reads a Loki [seconds, "value"] pair into milliseconds and a value.
func decodePoint(p [2]any) (int64, float64, error) {
	sec, ok := p[0].(float64)
	text, ok2 := p[1].(string)
	if !ok || !ok2 {
		return 0, 0, fmt.Errorf("unexpected sample %v", p)
	}
	v, err := strconv.ParseFloat(text, 64)
	return int64(math.Round(sec * 1000)), v, err
}

func lokiMatrixPoints(t *testing.T, m lokiMatrix) map[string]map[int64]float64 {
	t.Helper()
	out := map[string]map[int64]float64{}
	for _, s := range m.Data.Result {
		points := map[int64]float64{}
		for _, p := range s.Values {
			ms, v, err := decodePoint(p)
			if err != nil {
				t.Fatal(err)
			}
			points[ms] = v
		}
		out[fmtLabels(s.Metric)] = points
	}
	return out
}

func TestAgainstLoki(t *testing.T) {
	base := os.Getenv("GRAYLOKI_LOKI_URL")
	if base == "" {
		base = "http://127.0.0.1:13100"
	}
	anchor := seedAnchor(t)
	src := &lokiSource{base: base, client: &http.Client{Timeout: 30 * time.Second}}
	ctx := t.Context()
	if _, err := src.matrix(ctx, `count_over_time({service_name=~".+"}[1m])`, anchor, anchor.Add(time.Minute), time.Minute); err != nil {
		t.Skipf("lab Loki unavailable: %v", err)
	}

	// the lab Loki runs with align_queries_with_step (a query-frontend
	// middleware, off by default), which floors start and end to the step; the
	// windows start on multiples of every step used below so both sides
	// evaluate at the same times
	from := roundUp(anchor, 2*time.Minute)
	to := from.Add(3480 * time.Second)
	const sel = `{service_name=~".+"}`
	tests := []struct {
		name  string
		query string
		start time.Time
		end   time.Time
		step  time.Duration
		// ties between equal values pick different series in Loki from one
		// call to the next, so only the values are compared
		valuesOnly bool
	}{
		{name: "count_over_time", query: "count_over_time(" + sel + "[5m])", start: from, end: to, step: time.Minute},
		{name: "sum by level of rate", query: "sum by (level) (rate(" + sel + "[1m]))", start: from, end: to, step: 30 * time.Second},
		{name: "topk of sums", query: "topk(2, sum by (service_name) (count_over_time(" + sel + "[10m])))", start: from, end: to, step: 2 * time.Minute, valuesOnly: true},
		{name: "bottomk of rates", query: "bottomk(1, sum by (level) (rate(" + sel + "[5m])))", start: from, end: to, step: time.Minute, valuesOnly: true},
		{name: "five minute windows at one second", query: "rate(" + sel + "[5m])", start: from.Add(1800 * time.Second), end: from.Add(1920 * time.Second), step: time.Second},
		{name: "ratio of aggregations", query: "sum by (level) (count_over_time(" + sel + "[5m])) / sum by (level) (rate(" + sel + "[5m]))", start: from, end: to, step: time.Minute},
		{name: "comparison filter", query: "sum by (level) (count_over_time(" + sel + "[5m])) > 8", start: from, end: to, step: time.Minute},
		{name: "count of series", query: "count(count_over_time(" + sel + "[5m]))", start: from, end: to, step: time.Minute},
		{name: "offset", query: "count_over_time(" + sel + "[5m] offset 3m)", start: from.Add(600 * time.Second), end: from.Add(1800 * time.Second), step: time.Minute},
		{name: "absent", query: `absent_over_time({service_name="nothing"}[5m])`, start: from, end: from.Add(600 * time.Second), step: time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr, err := logql.ParseExpr(tt.query)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Evaluate(ctx, expr, tt.start, tt.end, tt.step, src)
			if err != nil {
				t.Fatal(err)
			}
			want, err := src.matrix(ctx, tt.query, tt.start, tt.end, tt.step)
			if err != nil {
				t.Fatal(err)
			}
			gotPoints, wantPoints := engineMatrix(got), lokiMatrixPoints(t, want)
			if tt.valuesOnly {
				gotPoints, wantPoints = byTime(gotPoints), byTime(wantPoints)
			}
			compare(t, gotPoints, wantPoints)
		})
	}

	t.Run("instant", func(t *testing.T) {
		at := from.Add(1800 * time.Second)
		query := "sum by (level) (rate(" + sel + "[5m]))"
		expr, err := logql.ParseExpr(query)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Evaluate(ctx, expr, at, at, 0, src)
		if err != nil {
			t.Fatal(err)
		}
		want, err := src.instant(ctx, query, at)
		if err != nil {
			t.Fatal(err)
		}
		gotPoints := map[string]map[int64]float64{}
		for _, s := range got.Vector {
			gotPoints[fmtLabels(s.Metric)] = map[int64]float64{s.T.UnixMilli(): s.V}
		}
		compare(t, gotPoints, lokiMatrixPoints(t, want))
	})
}

// byTime drops the labels: it keys the values of each step by their rank, so
// two results holding the same values for different series are equal.
func byTime(m map[string]map[int64]float64) map[string]map[int64]float64 {
	perStep := map[int64][]float64{}
	for _, points := range m {
		for ts, v := range points {
			perStep[ts] = append(perStep[ts], v)
		}
	}
	out := map[string]map[int64]float64{}
	for ts, vals := range perStep {
		sort.Float64s(vals)
		for rank, v := range vals {
			key := fmt.Sprintf("rank%d", rank)
			if out[key] == nil {
				out[key] = map[int64]float64{}
			}
			out[key][ts] = v
		}
	}
	return out
}

func compare(t *testing.T, got, want map[string]map[int64]float64) {
	t.Helper()
	if len(want) == 0 {
		t.Fatal("loki returned no series: the seed is missing or outside the window")
	}
	g, w := flatten(got), flatten(want)
	if len(g) != len(w) {
		t.Fatalf("got %d points, loki has %d\nengine: %v\nloki: %v", len(g), len(w), head(g), head(w))
	}
	for key, points := range want {
		for ts, v := range points {
			gv, ok := got[key][ts]
			if !ok || math.Abs(gv-v) > 1e-9*math.Max(1, math.Abs(v)) {
				t.Fatalf("%s at %d: engine %v (present %v), loki %v", key, ts, gv, ok, v)
			}
		}
	}
}

func head(s []string) []string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
