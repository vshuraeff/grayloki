//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"time"
)

// pageLimit bounds one oracle fetch; a full page is an error, never a silently truncated oracle.
const pageLimit = 5000

type lokiResponse struct {
	Data struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Stream map[string]string   `json:"stream"`
			Metric map[string]string   `json:"metric"`
			Values [][]json.RawMessage `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

func (l *Lab) lokiRange(ctx context.Context, expr string, w Window, extra url.Values) (lokiResponse, error) {
	q := url.Values{}
	q.Set("query", expr)
	q.Set("start", strconv.FormatInt(w.From.UnixNano(), 10))
	q.Set("end", strconv.FormatInt(w.To.UnixNano(), 10))
	for k, vs := range extra {
		q[k] = vs
	}
	var out lokiResponse
	b, err := l.doOK(ctx, "GET", l.cfg.LokiURL+"/loki/api/v1/query_range?"+q.Encode(), nil, nil)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, fmt.Errorf("decode loki response: %v: %s", err, excerpt(b))
	}
	return out, nil
}

// LokiLogs returns the entries real Loki holds for a log selector in the window, oldest first.
func (l *Lab) LokiLogs(ctx context.Context, expr string, w Window) ([]LogEntry, error) {
	resp, err := l.lokiRange(ctx, expr, w, url.Values{"limit": {strconv.Itoa(pageLimit)}, "direction": {"forward"}})
	if err != nil {
		return nil, err
	}
	var out []LogEntry
	for _, s := range resp.Data.Result {
		for _, v := range s.Values {
			if len(v) < 2 {
				return nil, fmt.Errorf("loki value has %d elements, want at least 2", len(v))
			}
			var ns, line string
			if err := json.Unmarshal(v[0], &ns); err != nil {
				return nil, fmt.Errorf("loki timestamp: %v", err)
			}
			if err := json.Unmarshal(v[1], &line); err != nil {
				return nil, fmt.Errorf("loki line: %v", err)
			}
			n, err := strconv.ParseInt(ns, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("loki timestamp %q: %v", ns, err)
			}
			out = append(out, LogEntry{ID: s.Stream["seed_id"], TS: n / int64(time.Millisecond), Line: line})
		}
	}
	if len(out) >= pageLimit {
		return nil, fmt.Errorf("loki returned a full page of %d entries for %s; narrow the window", pageLimit, expr)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out, nil
}

// LokiSeries evaluates a metric query on real Loki with the given step.
func (l *Lab) LokiSeries(ctx context.Context, expr string, w Window, step time.Duration) (Series, error) {
	resp, err := l.lokiRange(ctx, expr, w, url.Values{"step": {strconv.FormatFloat(step.Seconds(), 'f', -1, 64)}})
	if err != nil {
		return nil, err
	}
	if resp.Data.ResultType != "matrix" {
		return nil, fmt.Errorf("loki result type %q for %s, want matrix", resp.Data.ResultType, expr)
	}
	out := Series{}
	for _, s := range resp.Data.Result {
		samples := map[int64]float64{}
		for _, v := range s.Values {
			if len(v) != 2 {
				return nil, fmt.Errorf("loki sample has %d elements, want 2", len(v))
			}
			var sec float64
			var str string
			if err := json.Unmarshal(v[0], &sec); err != nil {
				return nil, fmt.Errorf("loki sample time: %v", err)
			}
			if err := json.Unmarshal(v[1], &str); err != nil {
				return nil, fmt.Errorf("loki sample value: %v", err)
			}
			f, err := strconv.ParseFloat(str, 64)
			if err != nil {
				return nil, fmt.Errorf("loki sample value %q: %v", str, err)
			}
			samples[int64(math.Round(sec*1000))] = f
		}
		out[seriesKey(s.Metric)] = samples
	}
	return out, nil
}
