//go:build integration

package graylog

import (
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLabUserStreamPermissions(t *testing.T) {
	client := NewClient("http://172.31.77.10:9000", "Remote-User", &http.Client{Timeout: 15 * time.Second})
	ctx := t.Context()
	timerange := Timerange{From: time.Unix(0, 0), To: time.Now().Add(time.Minute)}
	input := AggregateRequest{
		Query:     "_exists_:seed_id",
		Timerange: timerange,
		GroupBy:   []Grouping{{Field: "facility", Limit: 10}},
		Metrics:   []Metric{{Function: "count"}},
	}

	for _, tc := range []struct {
		login string
		want  []string
	}{
		{login: "alice", want: []string{"app"}},
		{login: "bob", want: []string{"app", "audit"}},
	} {
		t.Run(tc.login, func(t *testing.T) {
			result, err := client.Aggregate(t.Context(), tc.login, input)
			if err != nil {
				t.Fatal(err)
			}
			var facilities []string
			for _, row := range result.Datarows {
				raw, _ := result.Value(row, "facility")
				facility, ok := raw.(string)
				if !ok {
					t.Fatalf("facility has type %T", raw)
				}
				facilities = append(facilities, facility)
			}
			slices.Sort(facilities)
			if !slices.Equal(facilities, tc.want) {
				t.Fatalf("facilities = %q, want %q", facilities, tc.want)
			}
		})
	}

	bobStreams, err := client.Streams(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	audit := slices.IndexFunc(bobStreams, func(s Stream) bool { return s.Title == "audit" })
	if audit < 0 || bobStreams[audit].ID == "" {
		t.Fatal("bob's streams have no audit ID")
	}
	input.Streams = []string{bobStreams[audit].ID}
	if _, err := client.Aggregate(ctx, "alice", input); !errors.Is(err, ErrForbidden) {
		t.Fatalf("alice's named audit request: got %v, want ErrForbidden", err)
	}

	aliceStreams, err := client.Streams(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, stream := range aliceStreams {
		titles = append(titles, stream.Title)
	}
	slices.Sort(titles)
	if !slices.Equal(titles, []string{"app", "infra", "shop"}) {
		t.Fatalf("alice's streams = %q", titles)
	}
	fields, err := client.Fields(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(fields, func(f FieldType) bool { return f.Name == "facility" && f.Type.Type != "" }) {
		t.Fatal("alice's fields have no mapped facility type")
	}

	result, err := client.Search(ctx, "alice", MessagesRequest{
		Query:     "message:DUALSTREAM",
		Timerange: timerange,
		Sort:      "timestamp",
		SortOrder: "desc",
		Size:      10,
		Fields:    []string{"message", "streams"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Datarows) != 1 {
		t.Fatalf("DUALSTREAM search returned %d rows, want 1", len(result.Datarows))
	}
	row := result.Datarows[0]
	message, _ := result.Value(row, "message")
	if text, ok := message.(string); !ok || !strings.Contains(text, "DUALSTREAM") {
		t.Fatal("search did not return the DUALSTREAM fixture")
	}
	streams, _ := result.Value(row, "streams")
	if !reflect.DeepEqual(streams, []any{"", "app"}) {
		t.Fatalf("DUALSTREAM streams = %#v, want [\"\", \"app\"]", streams)
	}
}
