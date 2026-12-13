package lokiapi

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/logql"
	"grayloki/internal/lokiapi/wire"
	"grayloki/internal/translate"
)

// logs answers a log query: Graylog rows in the requested direction, the
// residual pipeline applied, stopped at the limit or at the scan limit.
func (a *queryAPI) logs(ctx context.Context, login string, selector *logql.LogSelectorExpr, req queryRequest, flags []string) (wire.QueryResponse, error) {
	if req.limit > queryMaxLimit {
		return wire.QueryResponse{}, &queryParamError{msg: fmt.Sprintf("max entries limit per query exceeded, limit > max_entries_limit_per_query (%d > %d)", req.limit, queryMaxLimit)}
	}
	streams, warnings, err := a.fetchLogs(ctx, login, selector, req)
	if errors.Is(err, graylog.ErrForbidden) {
		// a stream named in the query is not readable: an empty result, never its name.
		streams, warnings, err = nil, nil, nil
	}
	if err != nil {
		return wire.QueryResponse{}, err
	}
	return wire.NewStreamsResponse(streams, flags, wire.QueryMetadata{Warnings: warnings}), nil
}

func (a *queryAPI) fetchLogs(ctx context.Context, login string, selector *logql.LogSelectorExpr, req queryRequest) ([]wire.Stream, []string, error) {
	model, err := a.userModel(ctx, login)
	if err != nil {
		return nil, nil, err
	}
	plan, err := model.Plan(selector)
	if err != nil || plan.Empty {
		return nil, nil, err
	}
	search := graylog.MessagesRequest{
		Query:   plan.Query,
		Streams: plan.Streams,
		// loki reads [start, end); graylog's bounds are [from, to) in milliseconds.
		Timerange: graylog.Timerange{From: queryCeilMillis(req.start), To: queryCeilMillis(req.end)},
	}
	var (
		streams []wire.Stream
		byKey   = map[string]int{}
		matched int
	)
	scan, err := a.scanMessages(ctx, login, model, search, req.forward, &queryBudget{limit: a.limits.ScanLimit}, func(entry *translate.Entry) (bool, error) {
		if !plan.Apply(entry) {
			return true, nil
		}
		queryMoveDetectedLevel(entry)
		key := queryLabelsKey(entry.Labels)
		i, ok := byKey[key]
		if !ok {
			i = len(streams)
			byKey[key] = i
			streams = append(streams, wire.Stream{Labels: entry.Labels})
		}
		streams[i].Entries = append(streams[i].Entries, entry.Entry)
		matched++
		return matched < req.limit, nil
	})
	if err != nil {
		return nil, nil, err
	}
	var warnings []string
	if scan.exceeded {
		warnings = append(warnings, fmt.Sprintf("grayloki stopped after scanning %d Graylog messages (GRAYLOKI_SCAN_LIMIT); the result may be incomplete", a.limits.ScanLimit))
	}
	if scan.truncated {
		warnings = append(warnings, fmt.Sprintf("more than %d Graylog messages share one millisecond (the Graylog result window); some entries may be missing", a.tieWindow))
	}
	if scan.narrowed {
		warnings = append(warnings, "Graylog "+queryNarrowedText(scan.requested, scan.effective)+"; entries outside it may be missing")
	}
	return streams, warnings, nil
}

// moveDetectedLevel puts detected_level into structured metadata, where Loki
// emits it, after the pipeline has run: selectors may still name it.
func queryMoveDetectedLevel(entry *translate.Entry) {
	const name = "detected_level"
	level, ok := entry.Labels[name]
	if !ok {
		return
	}
	delete(entry.Labels, name)
	if entry.StructuredMetadata == nil {
		entry.StructuredMetadata = make(wire.Labels)
	}
	entry.StructuredMetadata[name] = level
}

// queryTieWindow is the most rows one Graylog search returns: OpenSearch's
// default result window.
const queryTieWindow = 10000

// queryBudget is the row budget of one request: GRAYLOKI_SCAN_LIMIT counts the
// rows scanned across every row-backed part of a query.
type queryBudget struct {
	limit   int // all rows when not positive
	scanned int
}

// queryScan reports how a scan ended.
type queryScan struct {
	exceeded  bool // the budget ran out while rows were left
	truncated bool // one millisecond held more rows than one search returns
	// saturated is the first such millisecond the scan met.
	saturated time.Time
	// narrowed is set when Graylog searched less than a requested range;
	// requested and effective are then the range of the first search it
	// shortened and the range it searched, and zero otherwise.
	narrowed             bool
	requested, effective graylog.Timerange
}

// messageSearcher is the Graylog message search a rowScanner pages through.
type messageSearcher interface {
	Search(context.Context, string, graylog.MessagesRequest) (graylog.TabularResponse, error)
}

// rowScanner pages Graylog message searches; pageSize and tieWindow are the
// search sizes, which tests make small.
type rowScanner struct {
	searcher  messageSearcher
	pageSize  int
	tieWindow int
}

func newRowScanner(searcher messageSearcher) rowScanner {
	return rowScanner{searcher: searcher, pageSize: queryPageSize, tieWindow: queryTieWindow}
}

// graylogEffective is the range Graylog searched; a bound missing from its
// answer is the requested one.
func graylogEffective(requested, effective graylog.Timerange) graylog.Timerange {
	if effective.From.IsZero() {
		effective.From = requested.From
	}
	if effective.To.IsZero() {
		effective.To = requested.To
	}
	return effective
}

// graylogNarrowed reports whether Graylog searched less than requested.
func graylogNarrowed(requested, effective graylog.Timerange) bool {
	effective = graylogEffective(requested, effective)
	return effective.From.After(requested.From) || effective.To.Before(requested.To)
}

// scanMessages pages through search in timestamp order and passes each row to
// visit until visit returns false or the rows run out, charging every row to
// budget.
//
// Pages move a time cursor instead of an offset, so the scan is not bound by
// the result window, and no page boundary splits a millisecond: Graylog keeps
// no stable order among equal timestamps, so a page that ends inside a
// millisecond leaves that millisecond to one request of its own, after which
// the scan continues strictly past it.
func (a rowScanner) scanMessages(ctx context.Context, login string, model translate.Model, search graylog.MessagesRequest, forward bool, budget *queryBudget, visit func(*translate.Entry) (bool, error)) (queryScan, error) {
	search.Sort = "timestamp"
	search.SortOrder = "desc"
	if forward {
		search.SortOrder = "asc"
	}
	search.Fields = model.Fields()
	search.From = 0
	// graylog floors both bounds to the millisecond and excludes its upper one;
	// ceiling them keeps the same millisecond rows and makes its effective
	// timerange echo the request exactly.
	search.Timerange = graylog.Timerange{From: queryCeilMillis(search.Timerange.From), To: queryCeilMillis(search.Timerange.To)}
	var result queryScan
	// searchEntries runs one search and keeps the first range Graylog shortened.
	searchEntries := func(req graylog.MessagesRequest) ([]translate.Entry, error) {
		page, err := a.searcher.Search(ctx, login, req)
		if err != nil {
			return nil, err
		}
		if effective := page.Metadata.EffectiveTimerange; !result.narrowed && graylogNarrowed(req.Timerange, effective) {
			result.narrowed, result.requested, result.effective = true, req.Timerange, graylogEffective(req.Timerange, effective)
		}
		entries := make([]translate.Entry, 0, len(page.Datarows))
		for _, row := range page.Datarows {
			entry, err := model.Entry(page, row)
			if err != nil {
				return nil, fmt.Errorf("graylog search row: %w", err)
			}
			entries = append(entries, entry)
		}
		return entries, nil
	}
	// each returns false when the scan is over: visit stopped or the budget ran out.
	// graylog holds a copy of a message in every index set of its streams, with
	// the same id and timestamp.
	var seenAt int64
	seen := make(map[string]bool)
	each := func(entries []translate.Entry) (bool, error) {
		for i := range entries {
			if entries[i].TimestampNanos != seenAt {
				seenAt = entries[i].TimestampNanos
				clear(seen)
			}
			if key := queryEntryKey(&entries[i]); seen[key] {
				continue
			} else {
				seen[key] = true
			}
			budget.scanned++
			if budget.limit > 0 && budget.scanned > budget.limit {
				result.exceeded = true
				return false, nil
			}
			if more, err := visit(&entries[i]); err != nil || !more {
				return false, err
			}
		}
		return true, nil
	}
	for search.Timerange.From.Before(search.Timerange.To) {
		search.Size = a.pageSize
		if budget.limit > 0 {
			search.Size = max(1, min(search.Size, budget.limit+1-budget.scanned))
		}
		entries, err := searchEntries(search)
		if err != nil {
			return result, err
		}
		full := len(entries) == search.Size
		var edge time.Time
		if full {
			edge = time.Unix(0, entries[len(entries)-1].TimestampNanos).Truncate(time.Millisecond)
			for len(entries) > 0 && time.Unix(0, entries[len(entries)-1].TimestampNanos).Truncate(time.Millisecond).Equal(edge) {
				entries = entries[:len(entries)-1]
			}
		}
		if more, err := each(entries); err != nil || !more {
			return result, err
		}
		if !full {
			return result, nil
		}

		tie := search
		tie.Timerange = graylog.Timerange{From: edge, To: edge.Add(time.Millisecond)}
		// the budget counts messages and this reads copies, so it is no bound here.
		tie.Size = a.tieWindow
		tied, err := searchEntries(tie)
		if err != nil {
			return result, err
		}
		if len(tied) == a.tieWindow && !result.truncated {
			result.truncated, result.saturated = true, edge
		}
		if more, err := each(tied); err != nil || !more {
			return result, err
		}
		if forward {
			search.Timerange.From = edge.Add(time.Millisecond)
		} else {
			search.Timerange.To = edge
		}
	}
	return result, nil
}

// queryEntryKey identifies a message among those of one timestamp. Graylog's
// events carry no message id.
func queryEntryKey(entry *translate.Entry) string {
	if id := entry.StructuredMetadata["graylog_message_id"]; id != "" {
		return id
	}
	return entry.Line + "\x00" + queryLabelsKey(entry.Labels) + "\x00" + queryLabelsKey(entry.StructuredMetadata)
}

// ceilMillis rounds t up to Graylog's millisecond precision.
func queryCeilMillis(t time.Time) time.Time {
	floor := t.Truncate(time.Millisecond)
	if floor.Equal(t) {
		return t
	}
	return floor.Add(time.Millisecond)
}

// queryLabelsKey is a canonical encoding of a label set.
func queryLabelsKey(labels map[string]string) string {
	var sb strings.Builder
	for _, name := range slices.Sorted(maps.Keys(labels)) {
		sb.WriteString(name)
		sb.WriteByte(0)
		sb.WriteString(labels[name])
		sb.WriteByte(0)
	}
	return sb.String()
}
