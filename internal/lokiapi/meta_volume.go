package lokiapi

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"grayloki/internal/logql"
	"grayloki/internal/lokiapi/wire"
	"grayloki/internal/translate"
)

// indexStats returns exact entry and byte totals. Streams estimates the number
// of streams for Grafana's query-size hints from the labels that aggregates can
// group, without host.
func (h metadataHandler) indexStats(req *metadataRequest) (any, error) {
	if err := h.load(req); err != nil {
		return nil, err
	}
	names := slices.DeleteFunc(req.streamLabelNames(), func(name string) bool {
		return name == "host" || !req.model.CanGroup(translate.Plan{}, []string{name})
	})
	var result wire.IndexStatsResponse
	series := make(map[string]struct{})
	add := func(labels wire.Labels, entries, bytes uint64) {
		maps.DeleteFunc(labels, func(name, _ string) bool { return !slices.Contains(names, name) })
		series[metadataLabelKey(labels)] = struct{}{}
		result.Entries += entries
		result.Bytes += bytes
	}
	totals, exact, err := h.aggregateTotals(req, names, 0)
	if err != nil {
		return nil, err
	}
	if exact {
		for _, t := range totals {
			add(t.labels, t.count, t.bytes)
		}
	} else {
		err = h.exactRows(req, func(entry *translate.Entry, _ translate.Plan) {
			add(entry.Labels, 1, entry.AccountedBytes)
		})
	}
	// graylog rows have no Loki chunk equivalent.
	result.Streams = uint64(len(series))
	return result, err
}

// metadataStamp is the sample time of Loki's volume_range for a message at ms:
// the last millisecond of its step, or the end of the query in the last step.
func metadataStamp(ms, step, end int64) int64 {
	if next := ms - ms%step + step; next < end {
		return next - 1
	}
	return end
}

type metadataVolumeSeries struct {
	labels  wire.Labels
	samples []wire.Sample
}

func (h metadataHandler) volume(req *metadataRequest) (any, error) {
	limit, err := metadataPositive(req.params.Get("limit"), "limit", 100, true)
	if err != nil {
		return nil, err
	}
	by := req.params.Get("aggregateBy")
	if by != "" && by != "series" && by != "labels" {
		return nil, &translate.QueryError{Message: "invalid aggregation option"}
	}
	// required holds the target labels that no matcher names: loki counts only
	// the streams that have them.
	var names, required []string
	if targets := req.params.Get("targetLabels"); targets != "" {
		names = strings.Split(targets, ",")
		for _, name := range names {
			if !slices.ContainsFunc(req.selectors[0].Matchers, func(m logql.Matcher) bool { return m.Name == name }) {
				required = append(required, name)
			}
		}
	} else {
		for _, matcher := range req.selectors[0].Matchers {
			names = append(names, matcher.Name)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	end := req.end.UnixMilli()
	var step int64
	if req.route == "index/volume_range" {
		step, err = metadataVolumeStep(req)
		if err != nil {
			return nil, &translate.QueryError{Message: "invalid volume step", Cause: err}
		}
		if end/step-req.from.UnixMilli()/step >= int64(h.Limits.MaxBuckets) {
			return nil, req.limitError("GRAYLOKI_MAX_BUCKETS", h.Limits.MaxBuckets)
		}
	}
	if err := h.load(req); err != nil {
		return nil, err
	}
	buckets := make(map[int64]map[string]uint64)
	labels := make(map[string]wire.Labels)
	add := func(stamp int64, stream wire.Labels, bytes uint64) {
		if slices.ContainsFunc(required, func(name string) bool { return stream[name] == "" }) {
			return
		}
		totals := buckets[stamp]
		if totals == nil {
			totals = make(map[string]uint64)
			buckets[stamp] = totals
		}
		if by == "labels" {
			for name := range stream {
				if len(names) == 0 || slices.Contains(names, name) {
					totals[name] += bytes
					labels[name] = wire.Labels{name: ""}
				}
			}
			return
		}
		group := stream
		if len(names) > 0 {
			group = make(wire.Labels, len(names))
			for _, name := range names {
				if value := stream[name]; value != "" {
					group[name] = value
				}
			}
		}
		key := metadataLabelKey(group)
		totals[key] += bytes
		labels[key] = group
	}
	project := req.streamLabelNames()
	if len(names) > 0 {
		known := append(project, "graylog_stream")
		unknown := func(name string) bool { return !slices.Contains(known, name) }
		if slices.ContainsFunc(required, unknown) {
			// no stream has such a label.
			req.plans = nil
		}
		project = slices.DeleteFunc(slices.Clone(names), unknown)
	}
	totals, exact, err := h.aggregateTotals(req, project, step)
	if err != nil {
		return nil, err
	}
	if exact {
		for _, total := range totals {
			add(total.stamp, total.labels, total.bytes)
		}
	} else if err := h.exactRows(req, func(entry *translate.Entry, plan translate.Plan) {
		stamp := end
		if step > 0 {
			ms := time.Unix(0, entry.TimestampNanos).UnixMilli()
			stamp = metadataStamp(ms, step, end)
		}
		if !slices.Contains(names, "graylog_stream") {
			add(stamp, entry.Labels, entry.AccountedBytes)
			return
		}
		// the volume of a message counts under each of its streams.
		for _, title := range streamTitles(plan, entry) {
			labels := maps.Clone(entry.Labels)
			labels["graylog_stream"] = title
			add(stamp, labels, entry.AccountedBytes)
		}
	}); err != nil {
		return nil, err
	}
	series := make(map[string]*metadataVolumeSeries)
	for _, stamp := range slices.Sorted(maps.Keys(buckets)) {
		totals := buckets[stamp]
		keys := metadataVolumeOrder(totals)
		for _, key := range keys[:min(len(keys), limit)] {
			set := series[key]
			if set == nil {
				set = &metadataVolumeSeries{labels: labels[key]}
				series[key] = set
			}
			set.samples = append(set.samples, wire.Sample{TimestampMillis: stamp, Value: float64(totals[key])})
		}
	}
	keys := slices.SortedFunc(maps.Keys(series), func(a, b string) int {
		if byVolume := cmp.Compare(series[b].samples[0].Value, series[a].samples[0].Value); byVolume != 0 {
			return byVolume
		}
		return cmp.Compare(a, b)
	})
	if slices.ContainsFunc(keys, func(key string) bool { return len(series[key].samples) > 1 }) {
		result := make([]wire.MatrixSeries, 0, len(keys))
		for _, key := range keys {
			set := series[key]
			result = append(result, wire.MatrixSeries{Metric: set.labels, Values: set.samples})
		}
		return wire.NewMatrixResponse(result, wire.QueryMetadata{}), nil
	}
	result := make([]wire.VectorSeries, 0, len(keys))
	for _, key := range keys {
		set := series[key]
		result = append(result, wire.VectorSeries{Metric: set.labels, Value: set.samples[0]})
	}
	return wire.NewVectorResponse(result, wire.QueryMetadata{}), nil
}

func metadataVolumeOrder(totals map[string]uint64) []string {
	return slices.SortedFunc(maps.Keys(totals), func(a, b string) int {
		if byVolume := cmp.Compare(totals[b], totals[a]); byVolume != 0 {
			return byVolume
		}
		return cmp.Compare(a, b)
	})
}

func metadataVolumeStep(req *metadataRequest) (int64, error) {
	value := req.params.Get("step")
	if value == "" {
		return max(1, int64(req.end.Sub(req.from).Seconds()/250)) * 1000, nil
	}
	if n, err := strconv.ParseFloat(value, 64); err == nil && n >= .001 && n < float64(math.MaxInt64/int64(time.Second)) {
		return int64(n * 1000), nil
	}
	duration, err := metadataDuration(value)
	if err != nil || duration < time.Millisecond {
		return 0, fmt.Errorf("expected at least one millisecond")
	}
	return duration.Milliseconds(), nil
}
