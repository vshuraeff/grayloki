package graylog

import (
	"encoding/json"
	"time"
)

type Timerange struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

func (t Timerange) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Type string    `json:"type"`
		From time.Time `json:"from"`
		To   time.Time `json:"to"`
	}{Type: "absolute", From: t.From.UTC(), To: t.To.UTC()})
}

type MessagesRequest struct {
	Query     string    `json:"query"`
	Streams   []string  `json:"streams,omitempty"`
	Timerange Timerange `json:"timerange"`
	Sort      string    `json:"sort,omitempty"`
	SortOrder string    `json:"sort_order,omitempty"`
	From      int       `json:"from"`
	Size      int       `json:"size"`
	Fields    []string  `json:"fields,omitempty"`
}

type AggregateRequest struct {
	Query     string     `json:"query"`
	Streams   []string   `json:"streams,omitempty"`
	Timerange Timerange  `json:"timerange"`
	GroupBy   []Grouping `json:"group_by,omitempty"`
	Metrics   []Metric   `json:"metrics"`
}

type Grouping struct {
	Field    string `json:"field"`
	Timeunit string `json:"timeunit,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

type Metric struct {
	Function string `json:"function"`
	Field    string `json:"field,omitempty"`
}

type TabularResponse struct {
	Schema   []Column `json:"schema"`
	Datarows [][]any  `json:"datarows"`
	Metadata Metadata `json:"metadata"`
}

type Column struct {
	ColumnType string `json:"column_type"`
	Type       string `json:"type"`
	Function   string `json:"function"`
	Field      string `json:"field"`
	Name       string `json:"name"`
}

type Metadata struct {
	EffectiveTimerange Timerange `json:"effective_timerange"`
}

// ColumnIndex looks up the schema name, falling back to the underlying field.
func (r TabularResponse) ColumnIndex(name string) (int, bool) {
	fieldIndex := -1
	for i, column := range r.Schema {
		if column.Name == name {
			return i, true
		}
		if fieldIndex < 0 && column.Field == name {
			fieldIndex = i
		}
	}
	return fieldIndex, fieldIndex >= 0
}

// Value returns the selected cell. A JSON null is a present cell with a nil value.
func (r TabularResponse) Value(row []any, name string) (any, bool) {
	column, ok := r.ColumnIndex(name)
	if !ok || column >= len(row) {
		return nil, false
	}
	return row[column], true
}

type Stream struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	IndexSetID string `json:"index_set_id"`
}

// Events reports whether the stream is one of Graylog's two built-in event
// streams, which a search covers only when it names them.
func (s Stream) Events() bool {
	return s.ID == "000000000000000000000002" || s.ID == "000000000000000000000003"
}

type FieldType struct {
	Name string        `json:"name"`
	Type FieldTypeInfo `json:"type"`
}

type FieldTypeInfo struct {
	Type       string   `json:"type"`
	Properties []string `json:"properties"`
}
