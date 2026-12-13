//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type frame struct {
	Schema struct {
		Fields []struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		} `json:"fields"`
	} `json:"schema"`
	Data struct {
		Values []json.RawMessage `json:"values"`
	} `json:"data"`
}

// queryFrames runs one Loki query through Grafana's /api/ds/query as the user. A step of zero is a log query.
func (l *Lab) queryFrames(ctx context.Context, u User, uid, expr string, w Window, step time.Duration) ([]frame, error) {
	q := map[string]any{
		"refId":      "A",
		"datasource": map[string]string{"uid": uid, "type": "loki"},
		"expr":       expr,
		"queryType":  "range",
		"maxLines":   pageLimit,
		"direction":  "forward",
		"intervalMs": 1000,
	}
	if step > 0 {
		q["step"] = step.String()
		q["intervalMs"] = step.Milliseconds()
	}
	req := map[string]any{
		"queries": []any{q},
		"from":    strconv.FormatInt(w.From.UnixMilli(), 10),
		"to":      strconv.FormatInt(w.To.UnixMilli(), 10),
	}
	status, b, err := l.do(ctx, "POST", l.cfg.GrafanaURL+"/api/ds/query", basicAuth(u.Login, u.Password), req)
	if err != nil {
		return nil, fmt.Errorf("grafana query %s as %s: %v", uid, u.Login, err)
	}
	var resp struct {
		Message string `json:"message"`
		Results map[string]struct {
			Status int     `json:"status"`
			Error  string  `json:"error"`
			Frames []frame `json:"frames"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &resp); err != nil {
		return nil, fmt.Errorf("grafana query %s as %s: status %d, undecodable body: %v: %s", uid, u.Login, status, err, excerpt(b))
	}
	res, ok := resp.Results["A"]
	if !ok || status != 200 {
		return nil, fmt.Errorf("grafana query %s as %s: status %d: %s", uid, u.Login, status, excerpt(b))
	}
	if res.Error != "" || res.Status != 200 {
		return nil, fmt.Errorf("grafana query %s as %s: result status %d: %s", uid, u.Login, res.Status, res.Error)
	}
	return res.Frames, nil
}

func (f frame) column(i int, out any) error {
	if i >= len(f.Data.Values) {
		return fmt.Errorf("frame has %d columns, want column %d", len(f.Data.Values), i)
	}
	return json.Unmarshal(f.Data.Values[i], out)
}

func (f frame) fieldIndex(name string) int {
	for i, fl := range f.Schema.Fields {
		if fl.Name == name {
			return i
		}
	}
	return -1
}

// DSLogs runs a log query through Grafana as the user and returns the lines of every frame.
func (l *Lab) DSLogs(ctx context.Context, u User, uid, expr string, w Window) ([]LogEntry, error) {
	frames, err := l.queryFrames(ctx, u, uid, expr, w, 0)
	if err != nil {
		return nil, err
	}
	var out []LogEntry
	for _, f := range frames {
		ti, li, bi := f.fieldIndex("Time"), f.fieldIndex("Line"), f.fieldIndex("labels")
		if ti < 0 || li < 0 || bi < 0 {
			return nil, fmt.Errorf("grafana %s as %s: frame lacks Time, Line or labels field: %+v", uid, u.Login, f.Schema.Fields)
		}
		var times []float64
		var lines []string
		var labels []map[string]string
		if err := f.column(bi, &labels); err != nil {
			return nil, fmt.Errorf("grafana %s as %s: labels column: %v", uid, u.Login, err)
		}
		if err := f.column(ti, &times); err != nil {
			return nil, fmt.Errorf("grafana %s as %s: Time column: %v", uid, u.Login, err)
		}
		if err := f.column(li, &lines); err != nil {
			return nil, fmt.Errorf("grafana %s as %s: Line column: %v", uid, u.Login, err)
		}
		if len(times) != len(lines) || len(labels) != len(lines) {
			return nil, fmt.Errorf("grafana %s as %s: %d times, %d labels for %d lines", uid, u.Login, len(times), len(labels), len(lines))
		}
		for i := range lines {
			out = append(out, LogEntry{ID: labels[i]["seed_id"], TS: int64(times[i]), Line: lines[i]})
		}
	}
	if len(out) >= pageLimit {
		return nil, fmt.Errorf("grafana %s as %s returned a full page of %d lines", uid, u.Login, pageLimit)
	}
	return out, nil
}

// DSSeries runs a metric query through Grafana as the user and returns its series.
func (l *Lab) DSSeries(ctx context.Context, u User, uid, expr string, w Window, step time.Duration) (Series, error) {
	frames, err := l.queryFrames(ctx, u, uid, expr, w, step)
	if err != nil {
		return nil, err
	}
	out := Series{}
	for _, f := range frames {
		ti, vi := f.fieldIndex("Time"), f.fieldIndex("Value")
		if ti < 0 || vi < 0 {
			return nil, fmt.Errorf("grafana %s as %s: frame lacks Time or Value field: %+v", uid, u.Login, f.Schema.Fields)
		}
		var times []float64
		var values []*float64
		if err := f.column(ti, &times); err != nil {
			return nil, fmt.Errorf("grafana %s as %s: Time column: %v", uid, u.Login, err)
		}
		if err := f.column(vi, &values); err != nil {
			return nil, fmt.Errorf("grafana %s as %s: Value column: %v", uid, u.Login, err)
		}
		if len(times) != len(values) {
			return nil, fmt.Errorf("grafana %s as %s: %d times for %d values", uid, u.Login, len(times), len(values))
		}
		key := seriesKey(f.Schema.Fields[vi].Labels)
		if out[key] == nil {
			out[key] = map[int64]float64{}
		}
		for i, v := range values {
			if v != nil {
				out[key][int64(times[i])] = *v
			}
		}
	}
	return out, nil
}

// DatasourceHealth is the answer of Grafana's datasource health check, run as the user.
type DatasourceHealth struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

// Health runs the Save and test check of a datasource as the user.
func (l *Lab) Health(ctx context.Context, u User, uid string) (DatasourceHealth, error) {
	var h DatasourceHealth
	status, b, err := l.do(ctx, "GET", l.cfg.GrafanaURL+"/api/datasources/uid/"+url.PathEscape(uid)+"/health", basicAuth(u.Login, u.Password), nil)
	if err != nil {
		return h, fmt.Errorf("datasource %s health as %s: %v", uid, u.Login, err)
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return h, fmt.Errorf("datasource %s health as %s: status %d, undecodable body: %v: %s", uid, u.Login, status, err, excerpt(b))
	}
	if h.Status == "" {
		return h, fmt.Errorf("datasource %s health as %s: status %d: %s", uid, u.Login, status, excerpt(b))
	}
	return h, nil
}

// Resource calls a datasource resource path, such as labels, as the user over the window and returns the
// body; the explicit range keeps the answer independent of Loki's default lookback.
func (l *Lab) Resource(ctx context.Context, u User, uid, path string, w Window) ([]byte, error) {
	q := url.Values{}
	q.Set("start", strconv.FormatInt(w.From.UnixNano(), 10))
	q.Set("end", strconv.FormatInt(w.To.UnixNano(), 10))
	b, err := l.doOK(ctx, "GET", l.cfg.GrafanaURL+"/api/datasources/uid/"+url.PathEscape(uid)+"/resources/"+strings.TrimLeft(path, "/")+"?"+q.Encode(), basicAuth(u.Login, u.Password), nil)
	if err != nil {
		return nil, fmt.Errorf("datasource %s resource %s as %s: %v", uid, path, u.Login, err)
	}
	return b, nil
}
