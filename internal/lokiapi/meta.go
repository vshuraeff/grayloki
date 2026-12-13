package lokiapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/identity"
	"grayloki/internal/logql"
	"grayloki/internal/lokiapi/wire"
	"grayloki/internal/translate"
)

type MetadataGraylog interface {
	Streams(context.Context, string) ([]graylog.Stream, error)
	Fields(context.Context, string) ([]graylog.FieldType, error)
	Search(context.Context, string, graylog.MessagesRequest) (graylog.TabularResponse, error)
	Aggregate(context.Context, string, graylog.AggregateRequest) (graylog.TabularResponse, error)
}

type MetadataOptions struct {
	Model  translate.Model
	Limits translate.Limits
	Now    func() time.Time
}

type metadataHandler struct {
	client  MetadataGraylog
	scanner rowScanner
	MetadataOptions
}

func RegisterMetadata(mux *http.ServeMux, client MetadataGraylog, opts MetadataOptions) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Limits.ScanLimit <= 0 {
		opts.Limits.ScanLimit = 10000
	}
	if opts.Limits.MaxBuckets <= 0 {
		opts.Limits.MaxBuckets = 20000
	}
	opts.Model.LabelFields = slices.Clone(opts.Model.LabelFields)
	h := metadataHandler{client: client, scanner: newRowScanner(client), MetadataOptions: opts}
	for _, route := range []struct {
		path   string
		handle func(*metadataRequest) (any, error)
	}{
		{"labels", h.labels}, {"label/{name}/values", h.labels},
		{"series", h.series}, {"index/stats", h.indexStats},
		{"index/volume", h.volume}, {"index/volume_range", h.volume},
		{"detected_labels", h.detectedLabels}, {"detected_fields", h.detectedFields},
		{"detected_field/{name}/values", h.detectedFields},
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			mux.HandleFunc(method+" /loki/api/v1/"+route.path, h.serve(route.path, route.handle))
		}
	}
}

type metadataRequest struct {
	ctx       context.Context
	login     string
	params    url.Values
	route     string
	name      string
	from, end time.Time
	model     translate.Model
	selectors []*logql.LogSelectorExpr
	streams   []graylog.Stream
	plans     []translate.Plan
	scanned   int
	// aggregator is prepared once for the routes that count several labels.
	aggregator *aggregator
}

func (h metadataHandler) serve(route string, handle func(*metadataRequest) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := identity.FromContext(r.Context())
		if !ok || principal.Login == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		req, err := h.parseRequest(r, principal.Login, route)
		var value any
		if err == nil {
			value, err = handle(req)
		}
		if errors.Is(err, graylog.ErrForbidden) {
			value, err = metadataEmpty(route), nil
		}
		if err != nil {
			status, message := queryErrorStatus(err)
			if writeErr := wire.WriteError(w, status, message); writeErr != nil {
				slog.DebugContext(r.Context(), "write Loki metadata error", "error", writeErr)
			}
			return
		}
		if err := wire.WriteJSON(w, value); err != nil {
			slog.DebugContext(r.Context(), "write Loki metadata response", "error", err)
		}
	}
}

func metadataEmpty(route string) any {
	switch route {
	case "series":
		return wire.NewSeriesResponse(nil)
	case "index/stats":
		return wire.IndexStatsResponse{}
	case "index/volume", "index/volume_range":
		return wire.NewVectorResponse(nil, wire.QueryMetadata{})
	case "detected_labels":
		return wire.DetectedLabelsResponse{}
	case "detected_fields", "detected_field/{name}/values":
		return wire.DetectedFieldsResponse{}
	default:
		return wire.NewLabelResponse(nil)
	}
}

func (h metadataHandler) parseRequest(r *http.Request, login, route string) (*metadataRequest, error) {
	if err := r.ParseForm(); err != nil {
		return nil, &translate.QueryError{Message: "invalid metadata request parameters", Cause: err}
	}
	now := h.Now()
	end, err := metadataTime(r.Form.Get("end"), now)
	if err != nil {
		return nil, &translate.QueryError{Message: "invalid end timestamp", Cause: err}
	}
	since := time.Hour
	if v := r.Form.Get("since"); v != "" {
		since, err = metadataDuration(v)
		if err != nil {
			return nil, &translate.QueryError{Message: "invalid since parameter", Cause: err}
		}
	}
	defaultStart := end
	if end.After(now) {
		defaultStart = now
	}
	from, err := metadataTime(r.Form.Get("start"), defaultStart.Add(-since))
	if err != nil {
		return nil, &translate.QueryError{Message: "invalid start timestamp", Cause: err}
	}
	if end.Before(from) {
		return nil, &translate.QueryError{Message: "end timestamp must not be before start time"}
	}
	queryParam := strings.TrimSpace(r.Form.Get("query"))
	allowPipeline := strings.HasPrefix(route, "detected_field")
	if queryParam == "" && (allowPipeline || strings.HasPrefix(route, "index/")) {
		return nil, &translate.QueryError{Message: "missing query"}
	}
	queries := []string{queryParam}
	if route == "series" {
		matches := append(slices.Clone(r.Form["match"]), r.Form["match[]"]...)
		if len(matches) > 0 {
			slices.Sort(matches)
			queries = slices.Compact(matches)
		}
	}
	selectors := make([]*logql.LogSelectorExpr, 0, len(queries))
	for _, query := range queries {
		selector := &logql.LogSelectorExpr{}
		query = strings.TrimSpace(query)
		if query != "" && !(strings.HasPrefix(query, "{") && strings.HasSuffix(query, "}") && strings.TrimSpace(query[1:len(query)-1]) == "") {
			expr, err := logql.ParseExpr(query)
			if err != nil {
				return nil, &translate.QueryError{Message: err.Error()}
			}
			var ok bool
			selector, ok = expr.(*logql.LogSelectorExpr)
			if !ok || (!allowPipeline && len(selector.Pipeline) > 0) {
				return nil, &translate.QueryError{Message: "metadata query requires a stream selector"}
			}
		}
		selectors = append(selectors, selector)
	}
	return &metadataRequest{
		ctx: r.Context(), login: login, params: r.Form, route: route, name: r.PathValue("name"),
		from: from, end: end, selectors: selectors, model: h.Model,
	}, nil
}

func metadataTime(value string, fallback time.Time) (time.Time, error) {
	t := fallback
	if value != "" {
		if n, err := strconv.ParseInt(value, 10, 64); err == nil {
			t = time.Unix(0, n)
			if len(value) <= 10 {
				t = time.Unix(n, 0)
			}
		} else if seconds, err := strconv.ParseFloat(value, 64); err == nil && strings.Contains(value, ".") &&
			seconds >= 0 && seconds < float64(math.MaxInt64/int64(time.Second)) {
			t = time.UnixMilli(int64(math.Round(seconds * 1000)))
		} else {
			var err error
			t, err = time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return time.Time{}, err
			}
		}
	}
	if t.Before(time.Unix(0, 0)) || !time.Unix(0, t.UnixNano()).Equal(t) {
		return time.Time{}, fmt.Errorf("timestamp outside the supported nanosecond range")
	}
	return t.UTC(), nil
}

func metadataDuration(value string) (time.Duration, error) {
	if d, err := time.ParseDuration(value); err == nil && d > 0 {
		return d, nil
	}
	// reuse the LogQL parser for Prometheus-style day, week and year units.
	if !strings.ContainsAny(value, "[]") {
		expr, err := logql.ParseExpr(`count_over_time({service_name=~".+"}[` + value + "])")
		if r, ok := expr.(*logql.RangeAggregationExpr); err == nil && ok && r.Range > 0 {
			return r.Range, nil
		}
	}
	return 0, fmt.Errorf("expected a positive duration")
}

func metadataPositive(value, name string, fallback int, zeroDefault bool) (int, error) {
	if value == "" || (zeroDefault && value == "0") {
		return fallback, nil
	}
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil || n == 0 || n > math.MaxInt32 {
		return 0, &translate.QueryError{Message: name + " must be a positive integer"}
	}
	return int(n), nil
}

func (h metadataHandler) load(req *metadataRequest) error {
	streams, err := h.client.Streams(req.ctx, req.login)
	if err != nil {
		if errors.Is(err, graylog.ErrForbidden) {
			return nil
		}
		return err
	}
	for _, stream := range streams {
		if stream.ID != "" && stream.Title != "" {
			req.streams = append(req.streams, stream)
		}
	}
	if len(req.streams) == 0 || (req.name == "graylog_stream" && req.unrestricted()) {
		return nil
	}
	req.model.FieldTypes, err = h.client.Fields(req.ctx, req.login)
	if errors.Is(err, graylog.ErrForbidden) {
		req.streams = nil
		return nil
	}
	if err != nil {
		return err
	}
	req.model.Streams = req.streams
	for _, selector := range req.selectors {
		plan, err := req.model.Plan(selector)
		if err != nil {
			return err
		}
		if !plan.Empty {
			req.plans = append(req.plans, plan)
		}
	}
	return nil
}

func (req *metadataRequest) unrestricted() bool {
	return len(req.selectors) == 1 && len(req.selectors[0].Matchers) == 0 && len(req.selectors[0].Pipeline) == 0
}

func (req *metadataRequest) timeRange() graylog.Timerange {
	from := req.from.Truncate(time.Millisecond)
	if from.Before(req.from) {
		from = from.Add(time.Millisecond)
	}
	// graylog excludes its upper bound; the Loki metadata windows include theirs.
	return graylog.Timerange{From: from, To: req.end.Truncate(time.Millisecond).Add(time.Millisecond)}
}

const metadataResultWindow = 10000

// exactRows passes every row of the request that matches a plan to add, read
// by the time-cursor pager of log queries, or fails: over GRAYLOKI_SCAN_LIMIT,
// on a millisecond holding more rows than one search returns, or when Graylog
// searched less than the requested range.
func (h metadataHandler) exactRows(req *metadataRequest, add func(*translate.Entry, translate.Plan)) error {
	timerange := req.timeRange()
	if !timerange.From.Before(timerange.To) {
		return nil
	}
	seen := make(map[string]struct{})
	budget := &queryBudget{limit: h.Limits.ScanLimit}
	for _, plan := range req.plans {
		search := graylog.MessagesRequest{Query: plan.Query, Streams: plan.Streams, Timerange: timerange}
		scan, err := h.scanner.scanMessages(req.ctx, req.login, req.model, search, false, budget, func(entry *translate.Entry) (bool, error) {
			id := entry.StructuredMetadata["graylog_message_id"]
			if _, exists := seen[id]; id != "" && exists {
				return true, nil
			}
			if entry.TimestampNanos < req.from.UnixNano() || entry.TimestampNanos > req.end.UnixNano() || !plan.Apply(entry) {
				return true, nil
			}
			if id != "" {
				seen[id] = struct{}{}
			}
			add(entry, plan)
			return true, nil
		})
		switch {
		case err != nil:
			return err
		case scan.exceeded:
			return req.limitError("GRAYLOKI_SCAN_LIMIT", h.Limits.ScanLimit)
		case scan.truncated:
			return &translate.QueryError{Message: fmt.Sprintf("%s exceeds Graylog result window of %d rows sharing one millisecond", req.route, h.scanner.tieWindow)}
		case scan.narrowed:
			return &translate.QueryError{Message: "Graylog shortened the requested timerange: " + queryNarrowedText(scan.requested, scan.effective)}
		}
	}
	return nil
}

// sampleRows passes the rows of a bounded sample to add: offset pages that
// never leave the Graylog result window, stopped at lineLimit matches when it
// is not zero.
func (h metadataHandler) sampleRows(req *metadataRequest, lineLimit int, add func(*translate.Entry, translate.Plan)) error {
	timerange := req.timeRange()
	if !timerange.From.Before(timerange.To) {
		return nil
	}
	fields := req.model.Fields()
	seen := make(map[string]struct{})
	budget := min(h.Limits.ScanLimit, metadataResultWindow)
	var matched int
	for _, plan := range req.plans {
		for offset := 0; ; {
			remaining := budget - req.scanned
			if remaining <= 0 {
				return nil
			}
			size := min(500, metadataResultWindow-offset, remaining)
			if lineLimit != 0 && plan.Exact {
				size = min(size, lineLimit-matched)
			}
			response, err := h.client.Search(req.ctx, req.login, graylog.MessagesRequest{
				Query: plan.Query, Streams: plan.Streams, Timerange: timerange,
				Sort: "timestamp", SortOrder: "desc", From: offset, Size: size, Fields: fields,
			})
			if err != nil {
				return err
			}
			if effective := response.Metadata.EffectiveTimerange; graylogNarrowed(timerange, effective) {
				return &translate.QueryError{Message: "Graylog shortened the requested timerange: " + queryNarrowedText(timerange, graylogEffective(timerange, effective))}
			}
			req.scanned += len(response.Datarows)
			for _, row := range response.Datarows {
				entry, err := req.model.Entry(response, row)
				if err != nil {
					return err
				}
				id := entry.StructuredMetadata["graylog_message_id"]
				if _, exists := seen[id]; id != "" && exists {
					continue
				}
				if entry.TimestampNanos < req.from.UnixNano() || entry.TimestampNanos > req.end.UnixNano() || !plan.Apply(&entry) {
					continue
				}
				if id != "" {
					seen[id] = struct{}{}
				}
				add(&entry, plan)
				matched++
				if matched == lineLimit {
					return nil
				}
			}
			if len(response.Datarows) < size {
				break
			}
			offset += len(response.Datarows)
		}
	}
	return nil
}

func (req *metadataRequest) limitError(name string, maximum int) error {
	return &translate.QueryError{Message: fmt.Sprintf("%s exceeds %s=%d", req.route, name, maximum)}
}
