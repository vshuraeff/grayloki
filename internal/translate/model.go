// package translate turns Graylog search results into Loki entries and plans.
package translate

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"grayloki/internal/graylog"
	"grayloki/internal/lokiapi/wire"
)

const (
	serviceName     = "service_name"
	detectedLevel   = "detected_level"
	streamLabel     = "graylog_stream"
	streamsMetadata = "graylog_streams"
	messageID       = "graylog_message_id"
	accountedSize   = "gl2_accounted_message_size"
	rawLevel        = "graylog_level"
	rawSource       = "graylog_source"
	levelUnknown    = "unknown"
	// unknownService is Loki's own value for an entry without a service.
	unknownService = "unknown_service"
)

type Model struct {
	ServiceField string
	LabelFields  []string
	FieldTypes   []graylog.FieldType
	// Streams are the streams the user can read. An entry names no others.
	Streams []graylog.Stream
	// RowLineFilters turns off the message search that narrows line filters.
	RowLineFilters bool
}

type Entry struct {
	wire.Entry
	Labels         wire.Labels
	StreamTitles   []string
	AccountedBytes uint64

	// elements holds the items of list-valued fields by entry name.
	elements              map[string][]string
	generatedErrorDetails bool
}

func (m Model) serviceField() string {
	if m.ServiceField == "" {
		return "source"
	}
	return m.ServiceField
}

// Fields lists the fields to read, those of the stream labels first: a long
// list is read in parts and only the first part picks the rows.
func (m Model) Fields() []string {
	fields := []string{"timestamp", "message", "source", "level", "streams", "gl2_message_id", accountedSize}
	for _, field := range append([]string{m.serviceField()}, m.LabelFields...) {
		if !slices.Contains(fields, field) {
			fields = append(fields, field)
		}
	}
	var metadata []string
	for _, field := range m.FieldTypes {
		if m.metadataField(field.Name) {
			metadata = append(metadata, field.Name)
		}
	}
	slices.Sort(metadata)
	return append(fields, slices.Compact(metadata)...)
}

// Entry translates a Graylog messages row. The messages API encodes a missing
// cell as "-", so a genuine "-" field value is also treated as absent. The
// message line is copied verbatim.
func (m Model) Entry(response graylog.TabularResponse, row []any) (Entry, error) {
	cells := make(map[string]any, len(response.Schema))
	for i, column := range response.Schema {
		if i >= len(row) {
			break
		}
		name := column.Field
		if name == "" {
			name = column.Name
		}
		value := row[i]
		if list, ok := value.([]any); ok && len(list) > 0 && !slices.ContainsFunc(list, func(item any) bool { return item != "-" }) {
			// the index cannot tell ["-"] from "-".
			value = "-"
		}
		if value == "-" && name != "message" {
			continue
		}
		cells[name] = value
	}

	timestamp, ok := cells["timestamp"].(string)
	if !ok {
		return Entry{}, fmt.Errorf("graylog row is missing its timestamp")
	}
	instant, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return Entry{}, fmt.Errorf("invalid graylog row timestamp: %w", err)
	}
	stamp := instant.UnixNano()
	if !time.Unix(0, stamp).Equal(instant) {
		return Entry{}, fmt.Errorf("graylog timestamp is outside the Loki nanosecond range")
	}
	line, ok := cells["message"].(string)
	if !ok {
		return Entry{}, fmt.Errorf("graylog row is missing its message")
	}

	entry := Entry{
		Entry:        wire.Entry{TimestampNanos: stamp, Line: line, StructuredMetadata: make(wire.Labels)},
		Labels:       make(wire.Labels),
		StreamTitles: m.readableTitles(cells["streams"]),
	}
	severity := text(cells["level"])
	level := levelName(severity)
	entry.Labels["level"] = level
	entry.Labels[detectedLevel] = level
	if level == levelUnknown && severity != "" {
		entry.StructuredMetadata[rawLevel] = severity
	}
	entry.put(entry.Labels, serviceName, m.serviceField(), cells[m.serviceField()])
	if entry.Labels[serviceName] == "" {
		entry.Labels[serviceName] = unknownService
	}
	entry.put(entry.Labels, "host", "source", cells["source"])
	if source := text(cells["source"]); source != entry.Labels["host"] {
		entry.StructuredMetadata[rawSource] = source
	}
	for _, field := range m.LabelFields {
		label := SanitizeLabelName(field)
		if label == "" || reservedLabel(label) {
			continue
		}
		if _, exists := entry.Labels[label]; !exists {
			entry.put(entry.Labels, label, field, cells[field])
		}
	}

	if len(entry.StreamTitles) != 0 {
		entry.StructuredMetadata[streamsMetadata] = strings.Join(entry.StreamTitles, ",")
	}
	if id := text(cells["gl2_message_id"]); id != "" {
		entry.StructuredMetadata[messageID] = id
	}
	entry.AccountedBytes = accountedBytes(cells[accountedSize])
	// a field that already has its metadata name keeps it; another field that
	// sanitizes to the same name gets a number.
	for _, plain := range []bool{true, false} {
		for _, column := range response.Schema {
			field := cmp.Or(column.Field, column.Name)
			if !m.metadataField(field) || cells[field] == nil {
				continue
			}
			name := m.metadataName(field)
			if (name == field) != plain {
				continue
			}
			unique := name
			for n := 2; ; n++ {
				if _, taken := entry.StructuredMetadata[unique]; !taken {
					break
				}
				unique = name + "_" + strconv.Itoa(n)
			}
			entry.put(entry.StructuredMetadata, unique, field, cells[field])
		}
	}
	return entry, nil
}

// put stores a field's value under name. An empty value is an absent one.
func (e *Entry) put(labels wire.Labels, name, field string, value any) {
	show := text
	if field == "source" {
		show = func(value any) string { return foldSource(text(value)) }
	}
	shown := show(value)
	if shown == "" {
		return
	}
	labels[name] = shown
	if list, ok := value.([]any); ok {
		if e.elements == nil {
			e.elements = make(map[string][]string)
		}
		for _, element := range list {
			e.elements[name] = append(e.elements[name], show(element))
		}
	}
}

// foldSource lowercases a source the way Graylog's analyser indexes it, one
// character at a time.
func foldSource(source string) string { return strings.Map(unicode.ToLower, source) }

// metadataField reports whether a field is shown as structured metadata.
func (m Model) metadataField(field string) bool {
	switch field {
	case "", "message", "timestamp", "streams", "source", "level", m.serviceField():
		return false
	default:
		return !strings.HasPrefix(field, "gl2_") && !slices.Contains(m.LabelFields, field)
	}
}

// metadataName is the structured metadata name of a field. A name that
// grayloki uses itself gets the suffix Loki gives to such clashes.
func (m Model) metadataName(field string) string {
	name := SanitizeLabelName(field)
	if reservedLabel(name) || slices.ContainsFunc(m.LabelFields, func(label string) bool { return SanitizeLabelName(label) == name }) {
		name += "_extracted"
	}
	return name
}

// Reserved reports whether grayloki gives name a meaning of its own.
func Reserved(name string) bool { return reservedLabel(name) }

func reservedLabel(label string) bool {
	switch label {
	case serviceName, "host", "level", detectedLevel, streamLabel, streamsMetadata, messageID, rawLevel, rawSource, errorLabel, errorDetailsLabel:
		return true
	default:
		return false
	}
}

func SanitizeLabelName(name string) string {
	var out strings.Builder
	for _, char := range name {
		digit := '0' <= char && char <= '9'
		if digit && out.Len() == 0 {
			out.WriteByte('_')
		}
		if digit || char == '_' || 'a' <= char && char <= 'z' || 'A' <= char && char <= 'Z' {
			out.WriteRune(char)
		} else {
			out.WriteByte('_')
		}
	}
	return out.String()
}

// levelName normalizes a syslog severity, or a level name stored as text.
func levelName(raw string) string {
	switch strings.ToLower(raw) {
	case "0", "1", "2", "emerg", "emergency", "panic", "alert", "crit", "critical", "fatal":
		return "critical"
	case "3", "err", "error":
		return "error"
	case "4", "warn", "warning":
		return "warn"
	case "5", "6", "notice", "info", "informational", "information":
		return "info"
	case "7", "debug":
		return "debug"
	case "trace":
		return "trace"
	default:
		return levelUnknown
	}
}

// readableTitles lists the titles of a row's streams. Graylog renders a stream
// the user cannot read as "" and a deleted one as its id; both are dropped.
func (m Model) readableTitles(cell any) []string {
	var result []string
	add := func(title string) {
		if title == "" || slices.Contains(result, title) {
			return
		}
		if m.Streams == nil || slices.ContainsFunc(m.Streams, func(stream graylog.Stream) bool { return stream.Title == title }) {
			result = append(result, title)
		}
	}
	switch titles := cell.(type) {
	case []any:
		for _, value := range titles {
			if title, ok := value.(string); ok {
				add(title)
			}
		}
	case []string:
		for _, title := range titles {
			add(title)
		}
	}
	return result
}

func text(value any) string {
	switch value := value.(type) {
	case nil:
		return ""
	case string:
		return value
	case []any, map[string]any, []string:
		if encoded, err := json.Marshal(value); err == nil {
			return string(encoded)
		}
	}
	return fmt.Sprint(value)
}

func accountedBytes(value any) uint64 {
	n, err := strconv.ParseUint(text(value), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// listed returns the items of a list that the entry still shows under name.
func (e *Entry) listed(name string) []string {
	if _, parsed := e.Parsed[name]; parsed {
		return nil
	}
	return e.elements[name]
}

func (e *Entry) Label(name string) string {
	value, _ := e.lookup(name)
	return value
}

func (e *Entry) lookup(name string) (string, wire.Labels) {
	for _, labels := range []wire.Labels{e.Parsed, e.StructuredMetadata, e.Labels} {
		if value, exists := labels[name]; exists {
			return value, labels
		}
	}
	return "", nil
}
