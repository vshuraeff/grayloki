package graylog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
)

var (
	ErrUnauthenticated = errors.New("graylog: unauthenticated")
	ErrForbidden       = errors.New("graylog: stream permission denied")
	// ErrRefused is an answer of 400, whose message can echo the query.
	ErrRefused = errors.New("graylog refused the request: HTTP 400")
)

type Client struct {
	broker *SessionBroker
}

func NewClient(baseURL, trustedHeader string, client *http.Client) *Client {
	return &Client{broker: NewSessionBroker(baseURL, trustedHeader, client)}
}

// fieldListLimit is the most bytes of field names one search asks for, and
// idsPerSearch the most messages it names. OpenSearch compiles the field list
// into one automaton and refuses it at about 48 kB (observed on Graylog 7.2.3),
// and it refuses a query of more than 1024 clauses.
const (
	fieldListLimit = 24 << 10
	idsPerSearch   = 400
)

const messageIDField = "gl2_message_id"

// idFields name a row. An event keeps its id in the field id; the index maps
// gl2_message_id to it for searches, but the rows do not show that.
var idFields = []string{messageIDField, "id"}

// Search runs one message search. A field list too long for OpenSearch is read
// in parts: the first search picks the rows, the others fetch more fields of
// those rows by message id.
func (c *Client) Search(ctx context.Context, login string, input MessagesRequest) (TabularResponse, error) {
	if len(splitFields(input.Fields)) == 1 {
		return c.search(ctx, login, input)
	}
	parts := splitFields(slices.DeleteFunc(slices.Clone(input.Fields), func(field string) bool { return slices.Contains(idFields, field) }))
	first := input
	first.Fields = slices.Concat(idFields, parts[0])
	result, err := c.search(ctx, login, first)
	if err != nil || len(result.Datarows) == 0 {
		return result, err
	}
	byID := make(map[string][]int)
	var ids []string
	for i, row := range result.Datarows {
		id := rowID(result, row)
		if id == "" {
			return TabularResponse{}, errors.New("graylog: a message has no id to read its remaining fields by")
		}
		if byID[id] == nil {
			ids = append(ids, id)
		}
		byID[id] = append(byID[id], i)
	}
	for _, fields := range parts[1:] {
		width := len(result.Schema)
		for batch := range slices.Chunk(ids, idsPerSearch) {
			// a message can have a copy in every index set of its streams.
			more, err := c.search(ctx, login, MessagesRequest{
				Query:     messageIDField + ":(\"" + strings.Join(batch, "\" OR \"") + "\")",
				Streams:   input.Streams,
				Timerange: input.Timerange,
				Size:      10000,
				Fields:    slices.Concat(idFields, fields),
			})
			if err != nil {
				return TabularResponse{}, err
			}
			if len(result.Schema) == width {
				if len(more.Schema) != len(idFields)+len(fields) {
					return TabularResponse{}, errors.New("graylog: an answer lacks requested fields")
				}
				result.Schema = append(result.Schema, more.Schema[len(idFields):]...)
				for i := range result.Datarows {
					for range fields {
						result.Datarows[i] = append(result.Datarows[i], "-")
					}
				}
			}
			found := make(map[string]bool, len(batch))
			for _, row := range more.Datarows {
				id := rowID(more, row)
				for _, i := range byID[id] {
					copy(result.Datarows[i][width:], row[min(len(idFields), len(row)):])
				}
				found[id] = true
			}
			if len(found) < len(batch) {
				return TabularResponse{}, errors.New("graylog: messages disappeared while their fields were read")
			}
		}
	}
	return result, nil
}

// rowID is the message id of a row, "" when it has none.
func rowID(response TabularResponse, row []any) string {
	for _, field := range idFields {
		value, _ := response.Value(row, field)
		if id, ok := value.(string); ok && id != "" && id != "-" {
			return id
		}
	}
	return ""
}

func splitFields(fields []string) [][]string {
	var parts [][]string
	start, size := 0, 0
	for i, field := range fields {
		if size += len(field); size > fieldListLimit && i > start {
			parts = append(parts, fields[start:i])
			start, size = i, len(field)
		}
	}
	return append(parts, fields[start:])
}

func (c *Client) search(ctx context.Context, login string, input MessagesRequest) (TabularResponse, error) {
	var result TabularResponse
	err := c.call(ctx, login, http.MethodPost, "/api/search/messages", input, &result)
	return result, err
}

func (c *Client) Aggregate(ctx context.Context, login string, input AggregateRequest) (TabularResponse, error) {
	var result TabularResponse
	err := c.call(ctx, login, http.MethodPost, "/api/search/aggregate", input, &result)
	return result, err
}

func (c *Client) Streams(ctx context.Context, login string) ([]Stream, error) {
	var result struct {
		Streams []Stream `json:"streams"`
	}
	err := c.call(ctx, login, http.MethodGet, "/api/streams", nil, &result)
	return result.Streams, err
}

func (c *Client) Fields(ctx context.Context, login string) ([]FieldType, error) {
	var result []FieldType
	err := c.call(ctx, login, http.MethodGet, "/api/views/fields", nil, &result)
	return result, err
}

func (c *Client) call(ctx context.Context, login, method, path string, input, output any) error {
	var body []byte
	if input != nil {
		var err error
		body, err = json.Marshal(input)
		if err != nil {
			return fmt.Errorf("graylog %s: encode request: %w", path, err)
		}
	}
	for attempt := 0; ; attempt++ {
		s, err := c.broker.get(ctx, login)
		if err != nil {
			return fmt.Errorf("graylog %s: get session: %w", path, err)
		}
		err = c.broker.do(ctx, method, path, login, s, body, output)
		if !errors.Is(err, ErrUnauthenticated) {
			return err
		}
		c.broker.invalidate(login, s)
		if attempt == 1 {
			return err
		}
	}
}

func (b *SessionBroker) do(ctx context.Context, method, path, login string, s *session, body []byte, output any) error {
	req, err := http.NewRequestWithContext(ctx, method, b.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("graylog %s: create request: %w", path, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-By", "grayloki")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if s == nil {
		req.Header.Set(b.trustedHeader, login)
	} else {
		req.SetBasicAuth(s.id, "session")
	}

	resp, err := b.http.Do(req)
	if err != nil {
		return fmt.Errorf("graylog %s: send request: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("graylog %s: %w", path, responseError(resp))
	}
	decoder := json.NewDecoder(resp.Body)
	decoder.UseNumber()
	if err := decoder.Decode(output); err != nil {
		return fmt.Errorf("graylog %s: decode response: %w", path, err)
	}
	return nil
}

func responseError(resp *http.Response) error {
	if resp.StatusCode == http.StatusUnauthorized {
		return ErrUnauthenticated
	}
	var body struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	err := json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(&body)
	if resp.StatusCode == http.StatusBadRequest {
		return ErrRefused
	}
	if err == nil {
		if resp.StatusCode == http.StatusForbidden &&
			(body.Type == "MissingStreamPermission" ||
				body.Message == "The search is referencing at least one stream you are not permitted to see") {
			return ErrForbidden
		}
		// graylog error messages can echo query input or credentials.
		switch body.Type {
		case "ApiError", "DetailedError", "MissingStreamPermission":
			return fmt.Errorf("HTTP %d (body type %s)", resp.StatusCode, body.Type)
		}
	}
	return fmt.Errorf("HTTP %d (body withheld)", resp.StatusCode)
}
