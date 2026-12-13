package wire

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
)

const (
	EncodingFlagsHeader = "X-Loki-Response-Encoding-Flags"
	CategorizeLabels    = "categorize-labels"
)

func ParseEncodingFlags(header string) []string {
	if header == "" {
		return nil
	}
	var flags []string
	for flag := range strings.SplitSeq(header, ",") {
		if !slices.Contains(flags, flag) {
			flags = append(flags, flag)
		}
	}
	return flags
}

type Stream struct {
	Labels  Labels
	Entries []Entry
}

type Entry struct {
	TimestampNanos     int64
	Line               string
	StructuredMetadata Labels
	Parsed             Labels
}

type TailResponse struct {
	Streams        []encodedStream `json:"streams"`
	DroppedEntries []DroppedEntry  `json:"dropped_entries,omitempty"`
	EncodingFlags  []string        `json:"encodingFlags,omitempty"`
}

type DroppedEntry struct {
	TimestampNanos int64  `json:"timestamp,string"`
	Labels         Labels `json:"labels,omitempty"`
}

func NewStreamsResponse(streams []Stream, flags []string, metadata QueryMetadata) QueryResponse {
	response := newQueryResponse("streams", encodeStreams(streams, slices.Contains(flags, CategorizeLabels)), metadata)
	response.Data.EncodingFlags = flags
	return response
}

func NewTailResponse(streams []Stream, dropped []DroppedEntry, flags []string) TailResponse {
	return TailResponse{
		Streams:        encodeStreams(streams, slices.Contains(flags, CategorizeLabels)),
		DroppedEntries: dropped,
		EncodingFlags:  flags,
	}
}

type encodedStream struct {
	Labels Labels     `json:"stream"`
	Values []logValue `json:"values"`
}

type logValue struct {
	entry      Entry
	categorize bool
}

func (v logValue) MarshalJSON() ([]byte, error) {
	stamp := strconv.FormatInt(v.entry.TimestampNanos, 10)
	if !v.categorize {
		return json.Marshal([2]string{stamp, v.entry.Line})
	}
	categories := struct {
		StructuredMetadata Labels `json:"structuredMetadata,omitempty"`
		Parsed             Labels `json:"parsed,omitempty"`
	}{
		StructuredMetadata: v.entry.StructuredMetadata,
		Parsed:             v.entry.Parsed,
	}
	return json.Marshal([3]any{stamp, v.entry.Line, categories})
}

func encodeStreams(streams []Stream, categorize bool) []encodedStream {
	result := make([]encodedStream, 0, len(streams))
	if categorize {
		for _, stream := range streams {
			values := make([]logValue, len(stream.Entries))
			for i, entry := range stream.Entries {
				values[i] = logValue{entry: entry, categorize: true}
			}
			result = append(result, encodedStream{Labels: stream.Labels, Values: values})
		}
		return result
	}

	// each distinct flattened label set becomes a stream.
	indexes := make(map[string]int, len(streams))
	for _, stream := range streams {
		if len(stream.Entries) == 0 {
			result = append(result, encodedStream{Labels: stream.Labels, Values: []logValue{}})
		}
		for _, entry := range stream.Entries {
			labels := stream.Labels
			if len(entry.StructuredMetadata)+len(entry.Parsed) > 0 {
				labels = make(Labels, len(stream.Labels)+len(entry.StructuredMetadata)+len(entry.Parsed))
				maps.Copy(labels, stream.Labels)
				maps.Copy(labels, entry.StructuredMetadata)
				maps.Copy(labels, entry.Parsed)
			}
			key := labelKey(labels)
			i, exists := indexes[key]
			if !exists {
				i = len(result)
				indexes[key] = i
				result = append(result, encodedStream{Labels: labels})
			}
			result[i].Values = append(result[i].Values, logValue{entry: entry})
		}
	}
	return result
}

func labelKey(labels Labels) string {
	var key []byte
	for _, name := range slices.Sorted(maps.Keys(labels)) {
		key = strconv.AppendQuote(key, name)
		key = strconv.AppendQuote(key, labels[name])
	}
	return string(key)
}
