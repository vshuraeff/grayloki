package lokiapi

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	queryDefaultLimit = 100
	// queryMaxLimit is the max_entries_limit_per_query advertised by drilldown-limits.
	queryMaxLimit = 5000
)

// queryRequest holds the parameters of query and query_range. An instant
// query has start equal to end and step zero.
type queryRequest struct {
	query   string
	start   time.Time
	end     time.Time
	step    time.Duration
	limit   int
	forward bool
	// partialSeries cuts a metric answer at the series limit instead of failing.
	partialSeries bool
}

// fromLogsDrilldown reads X-Query-Tags, such as "Source=grafana-lokiexplore-app".
// Loki answers this app with the series that fit the limit and a warning.
func fromLogsDrilldown(tags string) bool {
	for tag := range strings.SplitSeq(tags, ",") {
		key, value, _ := strings.Cut(tag, "=")
		if strings.EqualFold(key, "source") && strings.EqualFold(value, "grafana-lokiexplore-app") {
			return true
		}
	}
	return false
}

// queryParamError is a client error with Loki's message.
type queryParamError struct {
	msg string
}

func (e *queryParamError) Error() string { return e.msg }

func parseRangeQuery(form url.Values, now time.Time) (queryRequest, error) {
	req, err := parseQueryCommon(form)
	if err != nil {
		return req, err
	}
	if req.end, err = parseQueryTime(form.Get("end"), now); err != nil {
		return req, err
	}
	if req.start, err = parseQueryTime(form.Get("start"), req.end.Add(-time.Hour)); err != nil {
		return req, err
	}
	if req.end.Before(req.start) {
		return req, &queryParamError{msg: "end timestamp must not be before or equal to start time"}
	}
	if raw := form.Get("step"); raw != "" {
		if req.step, err = parseQueryStep(raw); err != nil {
			return req, err
		}
	} else {
		// loki's default: about 250 points, at least one second apart.
		req.step = time.Duration(math.Max(math.Floor(req.end.Sub(req.start).Seconds()/250), 1)) * time.Second
	}
	return req, nil
}

func parseInstantQuery(form url.Values, now time.Time) (queryRequest, error) {
	req, err := parseQueryCommon(form)
	if err != nil {
		return req, err
	}
	if req.start, err = parseQueryTime(form.Get("time"), now); err != nil {
		return req, err
	}
	req.end = req.start
	return req, nil
}

func parseQueryCommon(form url.Values) (queryRequest, error) {
	req := queryRequest{query: form.Get("query"), limit: queryDefaultLimit}
	if raw := form.Get("limit"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return req, &queryParamError{msg: fmt.Sprintf("cannot parse %q to a valid limit", raw)}
		}
		if n == 0 {
			return req, &queryParamError{msg: "limit must be a positive value"}
		}
		req.limit = int(n)
	}
	switch strings.ToUpper(form.Get("direction")) {
	case "", "BACKWARD":
	case "FORWARD":
		req.forward = true
	default:
		return req, &queryParamError{msg: fmt.Sprintf("invalid direction '%s'", form.Get("direction"))}
	}
	return req, nil
}

// parseQueryTime reads a timestamp as loki does: fractional unix seconds, unix
// seconds of at most ten digits, unix nanoseconds, or RFC 3339.
func parseQueryTime(raw string, def time.Time) (time.Time, error) {
	if raw == "" {
		return def, nil
	}
	if strings.Contains(raw, ".") {
		if seconds, err := strconv.ParseFloat(raw, 64); err == nil {
			whole, frac := math.Modf(seconds)
			frac = math.Round(frac*1000) / 1000
			return time.Unix(int64(whole), int64(frac*float64(time.Second))), nil
		}
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			return t, nil
		}
		return time.Time{}, &queryParamError{msg: fmt.Sprintf("cannot parse %q to a valid timestamp", raw)}
	}
	if len(raw) <= 10 {
		return time.Unix(n, 0), nil
	}
	return time.Unix(0, n), nil
}

// parseQueryStep reads float seconds or a duration such as 30s.
func parseQueryStep(raw string) (time.Duration, error) {
	var step time.Duration
	if seconds, err := strconv.ParseFloat(raw, 64); err == nil {
		ns := seconds * float64(time.Second)
		if ns > math.MaxInt64 || ns < math.MinInt64 {
			return 0, &queryParamError{msg: fmt.Sprintf("cannot parse %q to a valid duration. It overflows int64", raw)}
		}
		step = time.Duration(ns)
	} else if d, err := time.ParseDuration(raw); err == nil {
		step = d
	} else {
		return 0, &queryParamError{msg: fmt.Sprintf("cannot parse %q to a valid duration", raw)}
	}
	if step <= 0 {
		return 0, &queryParamError{msg: "zero or negative query resolution step widths are not accepted. Try a positive integer"}
	}
	return step, nil
}
