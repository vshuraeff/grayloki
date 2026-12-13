package lokiapi

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/translate"
)

const (
	bytesField = "gl2_accounted_message_size"
	indexField = "_index"
)

// the most ids or timestamps one Lucene query lists. OpenSearch refuses a
// query of more than 1024 clauses.
const maxClauses = 400

type messageAggregator interface {
	Aggregate(context.Context, string, graylog.AggregateRequest) (graylog.TabularResponse, error)
}

// aggregator counts the rows of an exact plan with Graylog aggregates.
type aggregator struct {
	client messageAggregator
	login  string
	model  translate.Model
	plan   translate.Plan
	limit  int      // groups per answer
	scopes []string // queries that match no message twice
}

type aggregateGroup struct {
	stamp        time.Time // start of the bucket
	labels       map[string]string
	count, bytes uint64
}

var errOffGrid = errors.New("graylog aggregate: buckets start off the requested grid")

// wholeAggregator counts every copy of a message.
func wholeAggregator(client messageAggregator, login string, model translate.Model, plan translate.Plan, limit int) aggregator {
	return aggregator{client: client, login: login, model: model, plan: plan, limit: limit, scopes: []string{plan.Count}}
}

// newAggregator prepares the searches that count each message of plan in
// timerange once. ok is false when only the rows can answer.
//
// Graylog stores a copy of a message in every index set that its streams write
// to, also for streams the user cannot read, and an aggregate counts each copy.
// When the searched messages have copies, every stream is counted in the index
// set with the most of its messages, without the messages counted before. That
// choice is a guess, so the ids found there are compared with all ids.
func newAggregator(ctx context.Context, client messageAggregator, login string, model translate.Model, plan translate.Plan, timerange graylog.Timerange, limit int) (a aggregator, ok bool, err error) {
	a = wholeAggregator(client, login, model, plan, limit)
	if !timerange.From.Before(timerange.To) {
		return a, true, nil
	}
	found, ok, err := a.stored(ctx, timerange, "")
	if err != nil || !ok {
		return a, false, err
	}
	searched := make(map[string][]string) // stream ids by title
	copied := false
	for _, stream := range model.Streams {
		if (len(plan.Streams) == 0 && !stream.Events()) || slices.Contains(plan.Streams, stream.ID) {
			searched[stream.Title] = append(searched[stream.Title], stream.ID)
			copied = copied || len(found[stream.Title]) > 1
		}
	}
	if !copied {
		return a, true, nil
	}
	// graylog reads a time without a zone as UTC.
	settled := "NOT gl2_processing_timestamp:[\"" + time.Now().Add(-refreshDelay).UTC().Format("2006-01-02 15:04:05.000") + "\" TO *]"
	old, ok, err := a.stored(ctx, timerange, settled)
	if err != nil || !ok {
		return a, false, err
	}
	homes := make(map[string][]string) // stream ids by index pattern
	patterns := make(map[string]bool)
	for title, ids := range searched {
		for pattern := range found[title] {
			patterns[pattern] = true
		}
		for _, id := range ids {
			counts, recent := old[title], found[title]
			if len(ids) > 1 && len(recent) > 1 {
				// streams that share a title share its rows.
				one, ok, err := a.stored(ctx, timerange, inStreams([]string{id}))
				if err != nil || !ok {
					return a, false, err
				}
				oneOld, ok, err := a.stored(ctx, timerange, inStreams([]string{id})+" AND "+settled)
				if err != nil || !ok {
					return a, false, err
				}
				counts, recent = oneOld[title], one[title]
			}
			home := ""
			for _, pattern := range slices.Sorted(maps.Keys(recent)) {
				if home == "" || cmp.Or(cmp.Compare(counts[pattern], counts[home]), cmp.Compare(recent[pattern], recent[home])) > 0 {
					home = pattern
				}
			}
			if home != "" {
				homes[home] = append(homes[home], id)
			}
		}
	}
	a.scopes = nil
	var counted, clauses []string
	for _, home := range slices.Sorted(maps.Keys(homes)) {
		ids := slices.Sorted(slices.Values(homes[home]))
		clause := inStreams(ids) + " AND " + inIndex(home)
		for _, other := range slices.Sorted(maps.Keys(patterns)) {
			// app_* also names the indices of the set app_1.
			if other != home && strings.HasPrefix(other, strings.TrimSuffix(home, "*")) {
				clause += " AND NOT " + inIndex(other)
			}
		}
		if len(counted) > 0 {
			clause += " AND NOT " + inStreams(counted)
		}
		if counted = append(counted, ids...); len(counted) > maxClauses {
			return a, false, nil
		}
		a.scopes = append(a.scopes, both(plan.Count, clause))
		clauses = append(clauses, "("+clause+")")
	}
	all, ok, err := a.ids(ctx, timerange, settled)
	if err != nil || !ok {
		return a, false, err
	}
	once, ok, err := a.ids(ctx, timerange, "("+strings.Join(clauses, " OR ")+") AND "+settled)
	return a, ok && maps.Equal(all, once), err
}

const (
	// maxStored is the most pairs of an index and a stream that are read.
	maxStored = 50000
	// refreshDelay is how long a stored message may stay invisible in one index
	// while its copy in another one is already found.
	refreshDelay = time.Minute
)

// stored counts the messages of plan that match clause by stream title and then
// by the pattern that names the indices of one index set. ok is false when there
// are too many of them.
func (a aggregator) stored(ctx context.Context, timerange graylog.Timerange, clause string) (map[string]map[string]uint64, bool, error) {
	resp, err := a.aggregate(ctx, graylog.AggregateRequest{
		Query: both(a.plan.Count, clause), Streams: a.plan.Streams, Timerange: timerange,
		GroupBy: []graylog.Grouping{{Field: indexField, Limit: maxStored + 1}, {Field: "streams", Limit: maxStored + 1}},
		Metrics: []graylog.Metric{{Function: "count"}},
	})
	if errors.Is(err, graylog.ErrRefused) || len(resp.Datarows) > maxStored {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out := make(map[string]map[string]uint64)
	for _, row := range resp.Datarows {
		count, ok := aggregateMetric(resp, row, "count", "")
		if !ok {
			return nil, false, errors.New("graylog aggregate: no count")
		}
		if count == 0 {
			continue
		}
		cell, _ := resp.Value(row, "streams")
		index, _ := resp.Value(row, indexField)
		title := fmt.Sprint(cell)
		if out[title] == nil {
			out[title] = make(map[string]uint64)
		}
		out[title][indexPattern(fmt.Sprint(index))] += count
	}
	return out, true, nil
}

// ids sketches the message ids of plan that match clause in up to 500 buckets.
// OpenSearch counts distinct values by their hashes, so the same ids give the
// same numbers however many copies there are. One more id changes the number of
// a bucket of up to about 3000 messages; in a larger one, a few can go unseen.
// ok is false when a message has no id or Graylog refuses the query.
func (a aggregator) ids(ctx context.Context, timerange graylog.Timerange, clause string) (map[string]uint64, bool, error) {
	seconds := int64(timerange.To.Sub(timerange.From)/(500*time.Second)) + 1
	resp, err := a.aggregate(ctx, graylog.AggregateRequest{
		Query: both(a.plan.Count, clause), Streams: a.plan.Streams, Timerange: timerange,
		GroupBy: []graylog.Grouping{{Field: "timestamp", Timeunit: strconv.FormatInt(seconds, 10) + "s"}},
		Metrics: []graylog.Metric{{Function: "card", Field: "gl2_message_id"}, {Function: "count", Field: "gl2_message_id"}, {Function: "count"}},
	})
	if errors.Is(err, graylog.ErrRefused) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out := make(map[string]uint64, len(resp.Datarows))
	for _, row := range resp.Datarows {
		bucket, _ := resp.Value(row, "timestamp")
		distinct, ok1 := aggregateMetric(resp, row, "card", "gl2_message_id")
		withID, ok2 := aggregateMetric(resp, row, "count", "gl2_message_id")
		count, ok3 := aggregateMetric(resp, row, "count", "")
		if !ok1 || !ok2 || !ok3 {
			return nil, false, errors.New("graylog aggregate: no number of ids")
		}
		if withID != count {
			return nil, false, nil
		}
		if distinct > 0 {
			out[fmt.Sprint(bucket)] = distinct
		}
	}
	return out, true, nil
}

// indexPattern names every index of the set that index belongs to: Graylog
// appends a number to the prefix of the set.
func indexPattern(index string) string {
	prefix := strings.TrimRight(index, "0123456789")
	if prefix == index || !strings.HasSuffix(prefix, "_") {
		return index
	}
	return prefix + "*"
}

func inIndex(pattern string) string {
	return indexField + ":" + strings.NewReplacer("-", `\-`, "+", `\+`).Replace(pattern)
}

func inStreams(ids []string) string { return "streams:(" + strings.Join(ids, " OR ") + ")" }

func both(query, clause string) string {
	switch {
	case clause == "":
		return query
	case query == "*":
		if strings.HasPrefix(clause, "NOT ") {
			return "*:* AND " + clause
		}
		return clause
	default:
		return query + " AND " + clause
	}
}

// groups counts the rows per bucket of interval and per value of names, which
// the model must be able to group. A zero interval puts all rows in one bucket.
// Groups may repeat a label set. ok is false when only the rows can answer.
func (a aggregator) groups(ctx context.Context, timerange graylog.Timerange, interval time.Duration, names []string, clause string) ([]aggregateGroup, bool, error) {
	if !timerange.From.Before(timerange.To) {
		return nil, true, nil
	}
	var fields []string
	for _, name := range names {
		field, ok := a.model.GroupField(name)
		if !ok {
			return nil, false, nil
		}
		if field != "" && !slices.Contains(fields, field) {
			fields = append(fields, field)
		}
	}
	var out []aggregateGroup
	for _, scope := range a.scopes {
		req := graylog.AggregateRequest{Query: both(scope, clause), Streams: a.plan.Streams, Timerange: timerange}
		found, ok, err := a.search(ctx, req, interval, names, fields)
		if narrow := quarterHours(interval); errors.Is(err, errOffGrid) && narrow < interval {
			// graylog aligns buckets to the user's time zone; every zone in use
			// is a whole number of quarter hours from UTC.
			found, ok, err = a.search(ctx, req, narrow, names, fields)
		}
		if errors.Is(err, errOffGrid) {
			return nil, false, nil
		}
		if err != nil || !ok {
			return nil, ok, err
		}
		// the rows of graylog also hold streams the user cannot read, so the
		// limit is for the groups that are left.
		if out = append(out, found...); len(out) > a.limit {
			return nil, true, &translate.LimitError{Limit: "GRAYLOKI_MAX_BUCKETS", Maximum: a.limit}
		}
	}
	return out, true, nil
}

// quarterHours is the widest bucket that divides both interval and 15 minutes.
func quarterHours(interval time.Duration) time.Duration {
	a, b := interval, 15*time.Minute
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func (a aggregator) search(ctx context.Context, req graylog.AggregateRequest, interval time.Duration, names, fields []string) ([]aggregateGroup, bool, error) {
	switch {
	case interval > 0:
		req.GroupBy = append(req.GroupBy, graylog.Grouping{Field: "timestamp", Timeunit: strconv.FormatInt(int64(interval/time.Second), 10) + "s"})
	case len(fields) == 0:
		// graylog requires a grouping even for a total.
		req.GroupBy = append(req.GroupBy, graylog.Grouping{Field: "timestamp", Timeunit: "1d"})
	}
	req.Metrics = []graylog.Metric{{Function: "count"}, {Function: "sum", Field: bytesField}}
	for _, field := range fields {
		if field == "streams" {
			// unreadable streams are dropped below and must not displace others.
			req.GroupBy = append(req.GroupBy, graylog.Grouping{Field: field, Limit: maxStored + 1})
			continue
		}
		req.GroupBy = append(req.GroupBy, graylog.Grouping{Field: field, Limit: a.groupLimit()})
		req.Metrics = append(req.Metrics, graylog.Metric{Function: "count", Field: field})
	}
	resp, err := a.aggregate(ctx, req)
	if errors.Is(err, graylog.ErrRefused) {
		if interval == 0 {
			return nil, false, nil
		}
		// OpenSearch builds at most 65535 buckets over all groups.
		return nil, true, &translate.QueryError{Message: fmt.Sprintf("Graylog refused to count in buckets of %s; a shorter range, or a range and step with a greater common divisor, may need fewer buckets", interval), Cause: err}
	}
	if err != nil {
		return nil, true, err
	}
	groups := make([]aggregateGroup, 0, len(resp.Datarows))
	for _, row := range resp.Datarows {
		var group aggregateGroup
		var ok bool
		if group.count, ok = aggregateMetric(resp, row, "count", ""); !ok {
			return nil, true, errors.New("graylog aggregate: no count")
		}
		if group.count == 0 {
			continue
		}
		size, _ := resp.Value(row, "metric: sum("+bytesField+")")
		bytes, err := strconv.ParseFloat(fmt.Sprint(size), 64)
		if err != nil || bytes < 0 || bytes >= 1<<53 || math.Trunc(bytes) != bytes {
			return nil, false, nil
		}
		group.bytes = uint64(bytes)
		if interval > 0 {
			stamp, _ := resp.Value(row, "timestamp")
			if group.stamp, err = time.Parse(time.RFC3339Nano, fmt.Sprint(stamp)); err != nil {
				return nil, true, errors.New("graylog aggregate: unreadable bucket")
			}
			if group.stamp.UnixMilli()%interval.Milliseconds() != 0 {
				return nil, true, errOffGrid
			}
		}
		cells := make(map[string]any, len(fields))
		for _, field := range fields {
			value, ok := resp.Value(row, field)
			if !ok {
				return nil, true, errors.New("graylog aggregate: no column for a group")
			}
			if field != "streams" {
				holding, ok := aggregateMetric(resp, row, "count", field)
				if !ok {
					return nil, true, errors.New("graylog aggregate: no count for a group")
				}
				if holding == 0 {
					// the placeholder group of rows without the field.
					continue
				}
				if holding != group.count {
					// a list counts once for every element.
					return nil, false, nil
				}
			} else {
				title := fmt.Sprint(value)
				named := a.titled(title)
				if named > 1 {
					// streams that share a title share its count, and a message
					// in both counts once.
					return nil, false, nil
				}
				if named == 0 || !a.plan.AcceptsTitle(title) {
					cells = nil
					break
				}
			}
			cells[field] = value
		}
		if cells == nil {
			continue
		}
		if group.labels, err = a.model.Group(names, cells); err != nil {
			return nil, true, err
		}
		groups = append(groups, group)
	}
	return groups, true, nil
}

// groupLimit asks for one group more than allowed, which shows a cut answer.
func (a aggregator) groupLimit() int { return min(a.limit, math.MaxInt32-1) + 1 }

// aggregate refuses an answer that does not cover the request.
func (a aggregator) aggregate(ctx context.Context, req graylog.AggregateRequest) (graylog.TabularResponse, error) {
	resp, err := a.client.Aggregate(ctx, a.login, req)
	if err != nil {
		return resp, err
	}
	if effective := resp.Metadata.EffectiveTimerange; graylogChanged(req.Timerange, effective) {
		return resp, &translate.QueryError{Message: "Graylog " + queryNarrowedText(req.Timerange, graylogEffective(req.Timerange, effective)) + "; the count would be incomplete"}
	}
	return resp, nil
}

// titled counts the readable streams with a title.
func (a aggregator) titled(title string) int {
	n := 0
	for _, stream := range a.model.Streams {
		if stream.Title == title {
			n++
		}
	}
	return n
}

func aggregateMetric(resp graylog.TabularResponse, row []any, function, field string) (uint64, bool) {
	value, ok := resp.Value(row, "metric: "+function+"("+field+")")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(fmt.Sprint(value), 10, 64)
	return n, err == nil
}

// graylogChanged reports whether an aggregate covered another range than
// requested, narrower or wider; a bound missing from its answer counts as the
// requested one.
func graylogChanged(requested, effective graylog.Timerange) bool {
	return (!effective.From.IsZero() && !effective.From.Equal(requested.From)) || (!effective.To.IsZero() && !effective.To.Equal(requested.To))
}

// streamTitles lists the titles of an entry that plan accepts.
func streamTitles(plan translate.Plan, entry *translate.Entry) []string {
	return slices.DeleteFunc(slices.Clone(entry.StreamTitles), func(title string) bool { return !plan.AcceptsTitle(title) })
}
