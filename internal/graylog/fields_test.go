package graylog

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// opensearch refuses a search for too many field names, so a wide schema is
// read in parts and joined by message id.
func TestClientSearchSplitsLongFieldLists(t *testing.T) {
	fields := []string{"message", messageIDField}
	for i := range 2000 {
		fields = append(fields, fmt.Sprintf("a_rather_long_field_name_%04d", i))
	}
	var requests []MessagesRequest
	lost := false
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/system/sessions", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"is_valid":true,"session_id":"fake"}`)
	})
	quoted := regexp.MustCompile(`"([^"]+)"`)
	mux.HandleFunc("POST /api/search/messages", func(w http.ResponseWriter, r *http.Request) {
		var req MessagesRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
		}
		requests = append(requests, req)
		// the second and third rows are copies of one message, the last is an event.
		ids := []string{"m1", "m2", "m2", "e1"}
		if len(requests) > 1 {
			ids = nil
			for _, match := range quoted.FindAllStringSubmatch(req.Query, -1) {
				ids = append(ids, match[1])
			}
			slices.Reverse(ids)
			if lost {
				ids = ids[1:]
			}
		}
		var resp TabularResponse
		for _, field := range req.Fields {
			resp.Schema = append(resp.Schema, Column{ColumnType: "field", Field: field})
		}
		for _, id := range ids {
			row := make([]any, len(req.Fields))
			for i, field := range req.Fields {
				row[i] = id + ":" + field
				if slices.Contains(idFields, field) {
					if row[i] = "-"; (field == "id") == (id == "e1") {
						row[i] = id
					}
				}
			}
			resp.Datarows = append(resp.Datarows, row)
		}
		json.NewEncoder(w).Encode(resp)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	client := NewClient(server.URL, "X-Lab-User", server.Client())
	input := MessagesRequest{Query: "*", Streams: []string{"s"}, Timerange: sampleTimerange(), Fields: fields, Size: 10}
	resp, err := client.Search(t.Context(), "alice", input)
	if err != nil {
		t.Fatal(err)
	}
	if len(requests) < 3 || len(resp.Datarows) != 4 {
		t.Fatalf("%d searches, %d rows", len(requests), len(resp.Datarows))
	}
	for _, req := range requests {
		if size := len(strings.Join(req.Fields, "")); size > fieldListLimit+len(messageIDField+"id") || !slices.Equal(req.Streams, input.Streams) {
			t.Errorf("a search lists %d bytes of field names in streams %v", size, req.Streams)
		}
	}
	for i, id := range []string{"m1", "m2", "m2", "e1"} {
		for _, field := range []string{"message", fields[2], fields[len(fields)-1]} {
			want := id + ":" + field
			if got, ok := resp.Value(resp.Datarows[i], field); !ok || got != want {
				t.Errorf("row %d %s = %v, want %s", i, field, got, want)
			}
		}
	}
	requests, lost = nil, true
	if _, err := client.Search(t.Context(), "alice", input); err == nil {
		t.Error("a message without its remaining fields was returned")
	}
}
