package lokiapi

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/translate"
)

type aggregateFunc func(graylog.AggregateRequest) graylog.TabularResponse

func (f aggregateFunc) Aggregate(_ context.Context, _ string, req graylog.AggregateRequest) (graylog.TabularResponse, error) {
	return f(req), nil
}

// answer builds a response whose rows hold the group cells, then one number
// used for every metric.
func answer(req graylog.AggregateRequest, rows ...[]any) graylog.TabularResponse {
	var resp graylog.TabularResponse
	for _, group := range req.GroupBy {
		resp.Schema = append(resp.Schema, graylog.Column{Field: group.Field})
	}
	for _, metric := range req.Metrics {
		resp.Schema = append(resp.Schema, graylog.Column{Name: "metric: " + metric.Function + "(" + metric.Field + ")"})
	}
	for _, row := range rows {
		cells := slices.Clone(row[:len(req.GroupBy)])
		for range req.Metrics {
			cells = append(cells, row[len(row)-1])
		}
		resp.Datarows = append(resp.Datarows, cells)
	}
	return resp
}

var aggregateRange = graylog.Timerange{From: qtT0, To: qtT0.Add(24 * time.Hour)}

// storedCopy is a message as one index holds it: with all its streams. Two
// copies with the same streams and the same time are one message.
type storedCopy struct {
	index   string
	streams string
	at      time.Duration // before now
}

// copyStore answers the aggregates of a user who reads the streams in titles.
// As graylog does, it searches only the index sets that the searched streams
// write to now.
type copyStore struct {
	noIDs  bool              // the messages have no gl2_message_id
	refuse string            // a metric that graylog refuses
	titles map[string]string // by stream id
	sets   map[string]string // index prefix by stream id
	copies []storedCopy
	now    time.Time
}

// matches evaluates the queries that aggregator builds.
func (s copyStore) matches(query string, stored storedCopy) (bool, error) {
	for _, op := range []string{" OR ", " AND "} {
		depth := 0
		for i := range query {
			switch {
			case query[i] == '(':
				depth++
			case query[i] == ')':
				depth--
			case depth == 0 && strings.HasPrefix(query[i:], op):
				left, err := s.matches(query[:i], stored)
				if err != nil {
					return false, err
				}
				right, err := s.matches(query[i+len(op):], stored)
				return (left && right) || (op == " OR " && (left || right)), err
			}
		}
	}
	if rest, ok := strings.CutPrefix(query, "NOT "); ok {
		found, err := s.matches(rest, stored)
		return !found, err
	}
	if query == "*" || query == "*:*" {
		return true, nil
	}
	if strings.HasPrefix(query, "(") {
		return s.matches(query[1:len(query)-1], stored)
	}
	if pattern, ok := strings.CutPrefix(query, "_index:"); ok {
		return path.Match(pattern, stored.index)
	}
	if ids, ok := strings.CutPrefix(query, "streams:("); ok {
		return slices.ContainsFunc(strings.Split(strings.TrimSuffix(ids, ")"), " OR "), func(id string) bool {
			return slices.Contains(strings.Split(stored.streams, ","), id)
		}), nil
	}
	if from, ok := strings.CutPrefix(query, `gl2_processing_timestamp:["`); ok {
		after, err := time.Parse("2006-01-02 15:04:05.000", strings.TrimSuffix(from, `" TO *]`))
		return !s.now.Add(-stored.at).Before(after), err
	}
	return false, fmt.Errorf("unexpected clause %q", query)
}

func (s copyStore) Aggregate(_ context.Context, _ string, req graylog.AggregateRequest) (graylog.TabularResponse, error) {
	if req.Metrics[0].Function == s.refuse {
		return graylog.TabularResponse{}, graylog.ErrRefused
	}
	searched := req.Streams
	if len(searched) == 0 {
		searched = slices.Collect(maps.Keys(s.titles))
	}
	rows := map[string][]any{}
	ids := map[string]map[storedCopy]int{} // copies per message
	for _, stored := range s.copies {
		streams := strings.Split(stored.streams, ",")
		at := s.now.Add(-stored.at)
		found, err := s.matches(req.Query, stored)
		if err != nil {
			return graylog.TabularResponse{}, err
		}
		if !found || at.Before(req.Timerange.From) || !at.Before(req.Timerange.To) ||
			!slices.ContainsFunc(searched, func(id string) bool { return slices.Contains(streams, id) }) ||
			!slices.ContainsFunc(searched, func(id string) bool { return s.sets[id] == strings.TrimRight(stored.index, "0123456789") }) {
			continue
		}
		groups := [][]any{nil}
		for _, by := range req.GroupBy {
			var cells []any
			switch by.Field {
			case indexField:
				cells = []any{stored.index}
			case "streams":
				for _, id := range streams {
					// graylog shows no title for an unreadable stream.
					cells = append(cells, s.titles[id])
				}
			case "timestamp":
				unit, err := metadataDuration(by.Timeunit)
				if err != nil {
					return graylog.TabularResponse{}, err
				}
				cells = []any{at.Truncate(unit).UTC().Format(time.RFC3339Nano)}
			}
			var next [][]any
			for _, group := range groups {
				for _, cell := range cells {
					next = append(next, append(slices.Clone(group), cell))
				}
			}
			groups = next
		}
		for _, group := range groups {
			key := fmt.Sprint(group)
			if rows[key] == nil {
				rows[key], ids[key] = group, map[storedCopy]int{}
			}
			ids[key][storedCopy{streams: stored.streams, at: stored.at}]++
		}
	}
	resp := answer(req)
	for key, row := range rows {
		for _, metric := range req.Metrics {
			n := len(ids[key])
			if metric.Function != "card" {
				n = 0
				for _, copies := range ids[key] {
					n += copies
				}
			}
			if s.noIDs && metric.Field == "gl2_message_id" {
				n = 0
			}
			row = append(row, json.Number(strconv.Itoa(n)))
		}
		resp.Datarows = append(resp.Datarows, row)
	}
	return resp, nil
}

// graylog stores a message once in every index set of its streams. The user
// reads a and b, or c and d, which share a title; nobody reads h.
func TestAggregateCountsCopiesOnce(t *testing.T) {
	const hour = time.Hour
	for _, tt := range []struct {
		name   string
		sets   string // of a, b, c, d
		copies []storedCopy
		want   uint64
		rows   bool // only the rows can answer
	}{
		{"none", "x_ y_ x_ y_", []storedCopy{{"x_0", "a", hour}, {"y_0", "b", hour}}, 2, false},
		{"readable", "x_ y_ x_ y_", []storedCopy{{"x_0", "a,b", hour}, {"y_0", "a,b", hour}, {"y_0", "b", hour}}, 2, false},
		{"for a hidden stream", "x_ y_ x_ y_", []storedCopy{{"x_0", "a,h", hour}, {"y_0", "a,h", hour}, {"x_0", "a", hour}}, 2, false},
		{"for a hidden stream beside a readable one", "x_ y_ x_ y_", []storedCopy{{"x_0", "a,h", hour}, {"y_0", "a,h", hour}, {"y_0", "b", hour}}, 2, false},
		{"in rotated indices", "x_ y_ x_ y_", []storedCopy{{"x_0", "a", 3 * hour}, {"x_1", "a,h", 2 * hour}, {"y_3", "a,h", 2 * hour}, {"x_1", "a,b", hour}, {"y_4", "a,b", hour}}, 3, false},
		{"index prefixes that contain each other", "x_ x_1_ x_ x_1_", []storedCopy{{"x_0", "a,b", hour}, {"x_1_0", "a,b", hour}, {"x_1_0", "b", hour}}, 2, false},
		{"streams that share a title", "z-z_ y_ x_ y_", []storedCopy{{"x_0", "c", hour}, {"y_0", "d", hour}, {"y_0", "d,h", hour}, {"z-z_0", "d,h", hour}}, 3, false},
		{"a stream that moved", "y_ x_ x_ y_", []storedCopy{{"x_0", "a", 3 * hour}, {"x_0", "a", 2 * hour}, {"y_0", "a", hour}}, 0, true},
		{"a stream that moved, mostly new", "y_ x_ x_ y_", []storedCopy{{"x_0", "a", 3 * hour}, {"y_0", "a", 2 * hour}, {"y_0", "a", hour}}, 0, true},
		{"a stream that moved and came back", "x_ y_ x_ y_", []storedCopy{{"x_0", "a", 5 * hour}, {"x_0", "a", 4 * hour}, {"y_0", "a", 3 * hour}, {"x_0", "a", 2 * hour}}, 0, true},
		{"a moved stream and a late clock", "y_ x_ x_ y_", []storedCopy{{"x_0", "a", hour}, {"x_0", "a", hour + time.Second}, {"y_0", "a", hour + 2*time.Second}}, 0, true},
		// graylog itself no longer searches the index set that the stream left.
		{"a stream that moved alone", "y_ y_ y_ y_", []storedCopy{{"x_0", "a", 2 * hour}, {"y_0", "a", hour}}, 1, false},
		// a copy becomes visible last in the stream's own index set, or first.
		{"just arrived", "x_ y_ x_ y_", []storedCopy{{"x_0", "a,h", hour}, {"y_0", "a,h", hour}, {"x_0", "a", hour}, {"y_0", "a,h", time.Second}}, 2, false},
		{"own message just arrived", "y_ x_ x_ y_", []storedCopy{{"x_0", "a,h", hour}, {"y_0", "a,h", hour}, {"y_0", "a", time.Second}}, 2, false},
		{"own message of a shared title just arrived", "x_ y_ x_ y_", []storedCopy{{"x_0", "d,h", hour}, {"y_0", "d,h", hour}, {"y_0", "d", time.Second}}, 2, false},
		{"shared title, copy visible first", "y_ x_ x_ y_", []storedCopy{{"y_0", "d,h", hour}, {"x_0", "d,h", hour}, {"y_0", "d", hour}, {"x_0", "d,h", time.Second}, {"x_0", "d,h", 2 * time.Second}}, 2, false},
		{"just arrived in the first index set", "y_ x_ x_ y_", []storedCopy{{"y_0", "a,h", hour}, {"x_0", "a,h", hour}, {"y_0", "a", hour}, {"x_0", "a,h", time.Second}}, 2, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Now().Truncate(time.Millisecond)
			store := copyStore{titles: map[string]string{"a": "A", "b": "B", "c": "twin", "d": "twin"}, sets: map[string]string{}, copies: tt.copies, now: now}
			var model translate.Model
			for i, id := range slices.Sorted(maps.Keys(store.titles)) {
				model.Streams = append(model.Streams, graylog.Stream{ID: id, Title: store.titles[id]})
				store.sets[id] = strings.Fields(tt.sets)[i]
			}
			timerange := graylog.Timerange{From: now.Add(-24 * hour), To: now.Add(time.Millisecond)}
			for _, plan := range []translate.Plan{{Count: "*"}, {Count: "streams:(a OR b OR c OR d)", Streams: []string{"a", "b", "c", "d"}}} {
				agg, ok, err := newAggregator(t.Context(), store, "bob", model, plan, timerange, 100)
				if err != nil || ok == tt.rows {
					t.Fatalf("ok=%v err=%v", ok, err)
				}
				if tt.rows {
					continue
				}
				groups, ok, err := agg.groups(t.Context(), timerange, 0, nil, "")
				var count uint64
				for _, group := range groups {
					count += group.count
				}
				if err != nil || !ok || count != tt.want {
					t.Fatalf("counted %d ok=%v err=%v in %q, want %d", count, ok, err, agg.scopes, tt.want)
				}
			}
		})
	}
}

// the comparison needs ids and an answer; without them the rows count.
func TestAggregateWithoutComparison(t *testing.T) {
	now := time.Now()
	timerange := graylog.Timerange{From: now.Add(-24 * time.Hour), To: now}
	model := translate.Model{Streams: []graylog.Stream{{ID: "a", Title: "A"}, {ID: "b", Title: "B"}}}
	for name, store := range map[string]copyStore{"compared": {}, "no ids": {noIDs: true}, "no pairs": {refuse: "count"}, "no sketch": {refuse: "card"}} {
		store.titles, store.sets, store.now = map[string]string{"a": "A", "b": "B"}, map[string]string{"a": "x_", "b": "y_"}, now
		store.copies = []storedCopy{{"x_0", "a,b", time.Hour}, {"y_0", "a,b", time.Hour}}
		if _, ok, err := newAggregator(t.Context(), store, "bob", model, translate.Plan{Count: "*"}, timerange, 100); err != nil || ok != (name == "compared") {
			t.Errorf("%s: ok=%v err=%v", name, ok, err)
		}
	}
}

type refusingAggregator struct{}

func (refusingAggregator) Aggregate(context.Context, string, graylog.AggregateRequest) (graylog.TabularResponse, error) {
	return graylog.TabularResponse{}, graylog.ErrRefused
}

func TestAggregateInTooManyBuckets(t *testing.T) {
	agg := aggregator{client: refusingAggregator{}, limit: 100, scopes: []string{"*"}}
	_, _, err := agg.groups(t.Context(), aggregateRange, time.Second, nil, "")
	if status, message := queryErrorStatus(err); status != http.StatusBadRequest || !strings.Contains(message, "buckets of 1s") {
		t.Fatalf("status %d message %q", status, message)
	}
	if _, ok, err := agg.groups(t.Context(), aggregateRange, 0, nil, ""); ok || err != nil {
		t.Fatalf("a total: ok=%v err=%v, want the rows to answer", ok, err)
	}
}

// graylog aligns buckets to the time zone of the user's profile.
func TestAggregateInAnotherTimeZone(t *testing.T) {
	for _, tt := range []struct {
		stamp    string
		interval time.Duration
		units    []string
		ok       bool
	}{
		{"2026-12-10T18:30:00.000Z", 6 * time.Hour, []string{"21600s", "900s"}, true},
		{"2026-12-10T18:30:00.000Z", 30 * time.Minute, []string{"1800s"}, true},
		{"2026-12-10T18:29:00.000Z", 7 * time.Minute, []string{"420s", "60s"}, true},
		// a historic zone that no quarter hour fits: the rows answer.
		{"2026-12-10T18:29:57.000Z", 15 * time.Minute, []string{"900s"}, false},
	} {
		var units []string
		client := aggregateFunc(func(req graylog.AggregateRequest) graylog.TabularResponse {
			units = append(units, req.GroupBy[0].Timeunit)
			return answer(req, []any{tt.stamp, json.Number("5")})
		})
		agg := aggregator{client: client, limit: 100, scopes: []string{"*"}}
		groups, ok, err := agg.groups(t.Context(), aggregateRange, tt.interval, nil, "")
		if err != nil || ok != tt.ok || (ok && len(groups) != 1) || !slices.Equal(units, tt.units) {
			t.Errorf("%s: groups %v ok=%v err=%v units %q, want %q", tt.interval, groups, ok, err, units, tt.units)
		}
	}
}

func TestAggregateLeavesListsAndSharedTitlesToRows(t *testing.T) {
	model := translate.Model{
		ServiceField: "service",
		FieldTypes:   []graylog.FieldType{metadataFixtureKeyword("service")},
		Streams:      []graylog.Stream{{ID: "1", Title: "app"}, {ID: "2", Title: "twin"}, {ID: "3", Title: "twin"}},
	}
	lists := false
	client := aggregateFunc(func(req graylog.AggregateRequest) graylog.TabularResponse {
		if req.GroupBy[0].Field == "streams" {
			title := "app"
			if lists {
				title = "twin"
			}
			rows := [][]any{{"", json.Number("9")}, {"6b1b4f17f8e75e57f5d3730b", json.Number("7")}, {title, json.Number("5")}}
			return answer(req, rows[:min(len(rows), req.GroupBy[0].Limit)]...)
		}
		resp := answer(req, []any{"web", json.Number("5")})
		if lists {
			// five rows hold ten values: the field is a list.
			resp.Datarows[0][len(resp.Schema)-1] = json.Number("10")
		}
		return resp
	})
	// the limit is for the groups of the answer: one that counted the rows of
	// unreadable streams would reveal them.
	agg := aggregator{client: client, model: model, limit: 1, scopes: []string{"*"}}
	for _, name := range []string{"service_name", "graylog_stream"} {
		lists = false
		if groups, ok, err := agg.groups(t.Context(), aggregateRange, 0, []string{name}, ""); err != nil || !ok || len(groups) != 1 {
			t.Errorf("%s: groups %v ok=%v err=%v", name, groups, ok, err)
		}
		lists = true
		if _, ok, err := agg.groups(t.Context(), aggregateRange, 0, []string{name}, ""); err != nil || ok {
			t.Errorf("%s: ok=%v err=%v, want the rows to answer", name, ok, err)
		}
	}
}
