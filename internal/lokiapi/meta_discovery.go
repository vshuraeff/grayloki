package lokiapi

import (
	"encoding/json"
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

func (h metadataHandler) labels(req *metadataRequest) (any, error) {
	if err := h.load(req); err != nil {
		return nil, err
	}
	values := make(map[string]struct{})
	if req.name == "graylog_stream" && req.unrestricted() {
		for _, stream := range req.streams {
			values[stream.Title] = struct{}{}
		}
		return wire.NewLabelResponse(slices.Sorted(maps.Keys(values))), nil
	}
	if len(req.plans) == 0 {
		return wire.NewLabelResponse(nil), nil
	}
	if req.name == "" {
		names, err := h.labelNames(req)
		return wire.NewLabelResponse(names), err
	}
	if req.name != "graylog_stream" && !slices.Contains(req.streamLabelNames(), req.name) {
		return wire.NewLabelResponse(nil), nil
	}
	sets, ok, err := h.labelSets(req, req.name)
	if err != nil {
		return nil, err
	}
	for _, set := range sets {
		if value := set[req.name]; value != "" {
			values[value] = struct{}{}
		}
	}
	if !ok {
		err = h.sampleRows(req, 0, func(entry *translate.Entry, plan translate.Plan) {
			if req.name == "graylog_stream" {
				for _, title := range streamTitles(plan, entry) {
					values[title] = struct{}{}
				}
			} else if value := entry.Labels[req.name]; value != "" {
				values[value] = struct{}{}
			}
		})
	}
	return wire.NewLabelResponse(slices.Sorted(maps.Keys(values))), err
}

// labelNames lists the labels that some row carries. Every row has a source, a
// service and a level, and belongs to a stream.
func (h metadataHandler) labelNames(req *metadataRequest) ([]string, error) {
	total, ok, err := h.labelSets(req)
	if err != nil || (ok && len(total) == 0) {
		return nil, err
	}
	names := []string{"graylog_stream"}
	var sampled []string
	for _, name := range req.streamLabelNames() {
		switch name {
		case "service_name", "host", "level", "detected_level":
			if ok {
				names = append(names, name)
				continue
			}
		}
		sets, grouped, err := h.labelSets(req, name)
		if err != nil {
			return nil, err
		}
		if !grouped {
			sampled = append(sampled, name)
		} else if slices.ContainsFunc(sets, func(set wire.Labels) bool { return set[name] != "" }) {
			names = append(names, name)
		}
	}
	if len(sampled) > 0 {
		found := make(map[string]bool)
		if err := h.sampleRows(req, 0, func(entry *translate.Entry, _ translate.Plan) {
			for _, name := range sampled {
				found[name] = found[name] || entry.Labels[name] != ""
			}
			ok = true
		}); err != nil {
			return nil, err
		}
		for name := range found {
			if found[name] {
				names = append(names, name)
			}
		}
	}
	if !ok {
		return nil, nil
	}
	slices.Sort(names)
	return names, nil
}

func (h metadataHandler) series(req *metadataRequest) (any, error) {
	if err := h.load(req); err != nil {
		return nil, err
	}
	names := req.streamLabelNames()
	found, ok, err := h.labelSets(req, names...)
	if err != nil {
		return nil, err
	}
	if !ok {
		seen := make(map[string]bool)
		err = h.sampleRows(req, 0, func(entry *translate.Entry, _ translate.Plan) {
			if key := metadataLabelKey(entry.Labels); !seen[key] {
				seen[key] = true
				found = append(found, entry.Labels)
			}
		})
	}
	slices.SortFunc(found, func(a, b wire.Labels) int { return strings.Compare(metadataLabelKey(a), metadataLabelKey(b)) })
	return wire.NewSeriesResponse(found), err
}

func (h metadataHandler) detectedLabels(req *metadataRequest) (any, error) {
	if err := h.load(req); err != nil {
		return nil, err
	}
	var result wire.DetectedLabelsResponse
	if len(req.plans) == 0 {
		return result, nil
	}
	counts := make(map[string]uint64)
	var sampled []string
	for _, name := range append(req.streamLabelNames(), "graylog_stream") {
		sets, ok, err := h.labelSets(req, name)
		if err != nil {
			return nil, err
		}
		if !ok {
			sampled = append(sampled, name)
		}
		for _, set := range sets {
			if set[name] != "" {
				counts[name]++
			}
		}
	}
	if len(sampled) > 0 {
		values := make(map[string]map[string]struct{})
		add := func(name, value string) {
			if value == "" {
				return
			}
			if values[name] == nil {
				values[name] = make(map[string]struct{})
			}
			values[name][value] = struct{}{}
		}
		if err := h.sampleRows(req, 0, func(entry *translate.Entry, plan translate.Plan) {
			for _, name := range sampled {
				if name == "graylog_stream" {
					for _, title := range streamTitles(plan, entry) {
						add(name, title)
					}
				} else {
					add(name, entry.Labels[name])
				}
			}
		}); err != nil {
			return nil, err
		}
		for name, set := range values {
			counts[name] = uint64(len(set))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		result.DetectedLabels = append(result.DetectedLabels, wire.DetectedLabel{Label: name, Cardinality: counts[name]})
	}
	return result, nil
}

type metadataFieldValues struct {
	values  map[string]struct{}
	kind    string
	parsers []string
}

func (h metadataHandler) detectedFields(req *metadataRequest) (any, error) {
	const defaultFieldLimit = 1000
	lines, err := metadataPositive(req.params.Get("line_limit"), "line_limit", 100, false)
	if err != nil {
		return nil, err
	}
	rawLimit := req.params.Get("limit")
	if rawLimit == "" {
		rawLimit = req.params.Get("field_limit")
	}
	limit, err := metadataPositive(rawLimit, "limit", defaultFieldLimit, false)
	if err != nil {
		return nil, err
	}
	if err := h.load(req); err != nil {
		return nil, err
	}
	jsonPlan, err := req.model.Plan(&logql.LogSelectorExpr{Pipeline: []logql.Stage{&logql.JSONStage{}}})
	if err != nil {
		return nil, err
	}
	logfmtPlan, err := req.model.Plan(&logql.LogSelectorExpr{Pipeline: []logql.Stage{&logql.LogfmtStage{}}})
	if err != nil {
		return nil, err
	}
	fields := make(map[string]*metadataFieldValues)
	if err := h.sampleRows(req, lines, func(entry *translate.Entry, _ translate.Plan) {
		observe := func(labels wire.Labels, parser string) {
			for _, name := range slices.Sorted(maps.Keys(labels)) {
				if name == "__error__" || name == "__error_details__" || name == "__preserve_error__" || (req.name != "" && name != req.name) {
					continue
				}
				if fields[name] == nil {
					if req.name == "" && len(fields) >= limit {
						continue
					}
					fields[name] = &metadataFieldValues{values: make(map[string]struct{})}
				}
				field := fields[name]
				value := labels[name]
				kind := metadataFieldType(value)
				if field.kind == "" {
					field.kind = kind
				} else if kind != field.kind {
					field.kind = "string"
				}
				if req.name == "" || len(field.values) < limit {
					field.values[value] = struct{}{}
				}
				if parser != "" && !slices.Contains(field.parsers, parser) {
					field.parsers = append(field.parsers, parser)
				}
			}
		}
		observe(entry.StructuredMetadata, "")
		if level, ok := entry.Labels["detected_level"]; ok {
			observe(wire.Labels{"detected_level": level}, "")
		}
		observe(entry.Parsed, "")
		entry.Parsed = nil
		jsonPlan.Apply(entry)
		parser := "json"
		if entry.Parsed["__error__"] != "" {
			entry.Parsed = nil
			logfmtPlan.Apply(entry)
			parser = "logfmt"
		}
		observe(entry.Parsed, parser)
	}); err != nil {
		return nil, err
	}
	var result wire.DetectedFieldsResponse
	if len(fields) == 0 {
		return result, nil
	}
	result.Limit = uint32(limit)
	if req.name != "" {
		result.Values = slices.Sorted(maps.Keys(fields[req.name].values))
		return result, nil
	}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		field := fields[name]
		slices.Sort(field.parsers)
		result.Fields = append(result.Fields, wire.DetectedField{
			Label: name, Type: metadataShownType(field.kind), Cardinality: uint64(len(field.values)), Parsers: field.parsers,
		})
	}
	return result, nil
}

// metadataShownType hides the types for which Logs Drilldown sends an unwrapped
// avg_over_time, which grayloki does not evaluate; as a string the field gets
// its counts by value instead.
func metadataShownType(kind string) string {
	switch kind {
	case "float", "bytes", "duration":
		return "string"
	}
	return kind
}

func metadataFieldType(value string) string {
	if _, err := strconv.ParseInt(value, 10, 64); err == nil {
		return "int"
	}
	if _, err := strconv.ParseFloat(value, 64); err == nil {
		return "float"
	}
	if _, err := strconv.ParseBool(value); err == nil {
		return "boolean"
	}
	if _, err := time.ParseDuration(value); err == nil {
		return "duration"
	}
	trimmed := strings.ToLower(strings.TrimSpace(value))
	for _, suffix := range []string{"b", "kb", "mb", "gb", "tb", "pb", "eb", "kib", "mib", "gib", "tib", "pib", "eib",
		"k", "m", "g", "t", "p", "e", "ki", "mi", "gi", "ti", "pi", "ei"} {
		if number, ok := strings.CutSuffix(trimmed, suffix); ok {
			if n, err := strconv.ParseFloat(strings.TrimSpace(number), 64); err == nil && n >= 0 && !math.IsInf(n, 0) {
				return "bytes"
			}
		}
	}
	return "string"
}

func metadataLabelKey(labels wire.Labels) string {
	// json.Marshal on a map of strings cannot return an encoding error.
	key, _ := json.Marshal(map[string]string(labels))
	return string(key)
}
