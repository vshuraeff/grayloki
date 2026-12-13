//go:build integration

package lokiapi

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/translate"
)

// TestScanMessagesPagesLabGraylog pages bob's messages on the lab Graylog in
// small pages and in one page, in both directions: every message once, in
// timestamp order. Run it from the trusted runner address (lab/README.md).
func TestScanMessagesPagesLabGraylog(t *testing.T) {
	client := graylog.NewClient("http://172.31.77.10:9000", "Remote-User", &http.Client{Timeout: 30 * time.Second})
	api := newQueryAPI(client, QueryOptions{Model: translate.Model{ServiceField: "service", LabelFields: []string{"facility"}}})
	model, err := api.userModel(t.Context(), "bob")
	if err != nil {
		t.Fatal(err)
	}
	// the messages of lab/hard.sh, 40 of which share one millisecond.
	from := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	search := graylog.MessagesRequest{Query: "*", Timerange: graylog.Timerange{From: from, To: from.Add(time.Hour)}}
	type row struct {
		id string
		ts int64
	}
	scan := func(pageSize int, forward bool) []row {
		api.pageSize = pageSize
		var rows []row
		scan, err := api.scanMessages(t.Context(), "bob", model, search, forward, &queryBudget{}, func(e *translate.Entry) (bool, error) {
			rows = append(rows, row{id: e.StructuredMetadata["graylog_message_id"], ts: e.TimestampNanos})
			return true, nil
		})
		if err != nil || scan != (queryScan{}) {
			t.Fatalf("page size %d forward %v: scan %+v, err %v", pageSize, forward, scan, err)
		}
		return rows
	}
	for _, forward := range []bool{true, false} {
		small, whole := scan(7, forward), scan(queryPageSize, forward)
		if len(whole) == 0 || len(whole) >= queryPageSize {
			t.Fatalf("forward %v: %d rows in one page; the comparison needs between 1 and %d; was lab/hard.sh run?", forward, len(whole), queryPageSize-1)
		}
		if !slices.Equal(small, whole) {
			t.Errorf("forward %v: pages of 7 read %d rows, one page %d, sequences differ", forward, len(small), len(whole))
		}
		seen := map[string]bool{}
		for i, r := range small {
			if seen[r.id] {
				t.Errorf("forward %v: message read twice", forward)
			}
			seen[r.id] = true
			if i > 0 && (forward && r.ts < small[i-1].ts || !forward && r.ts > small[i-1].ts) {
				t.Errorf("forward %v: row %d out of timestamp order", forward, i)
			}
		}
		t.Logf("forward %v: %d rows", forward, len(small))
	}
}
