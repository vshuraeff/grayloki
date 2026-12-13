//go:build e2e

package e2e

import (
	"bufio"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// the messages of lab/hard.sh: bob's in hard/messages.jsonl, carol's made by the script.
var (
	carol       = labUser("carol")
	bobWindow   = Window{From: time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	carolWindow = Window{From: time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)}
)

type hardRow struct {
	at     int64
	line   string
	labels map[string]string
}

// hardRows runs a log query and keys its rows by tid; a tid that comes twice fails the test.
func hardRows(t *testing.T, lab *Lab, user User, query string, w Window) map[string]hardRow {
	t.Helper()
	frames, err := lab.queryFrames(t.Context(), user, dsGrayloki, query, w, 0)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	out := map[string]hardRow{}
	for _, f := range frames {
		var times []float64
		var lines []string
		var labels []map[string]string
		for name, column := range map[string]any{"Time": &times, "Line": &lines, "labels": &labels} {
			if err := f.column(f.fieldIndex(name), column); err != nil {
				t.Fatalf("%s: column %s: %v", query, name, err)
			}
		}
		for i := range lines {
			tid := labels[i]["tid"]
			if _, twice := out[tid]; twice || tid == "" {
				t.Fatalf("%s: message %q comes twice or has no tid", query, tid)
			}
			out[tid] = hardRow{int64(times[i]), lines[i], labels[i]}
		}
	}
	return out
}

func TestHardMessagesComeBackOnce(t *testing.T) {
	file, err := os.Open("../lab/hard/messages.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	lab := newTestLab()
	rows := hardRows(t, lab, bob, `{facility=~"torture.*"}`, bobWindow)
	sent := 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 1<<20)
	for ; scanner.Scan(); sent++ {
		var m struct {
			ID   string      `json:"_tid"`
			Text string      `json:"short_message"`
			At   json.Number `json:"timestamp"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		row, ok := rows[m.ID]
		if !ok {
			t.Errorf("%s is missing; was lab/hard.sh run?", m.ID)
			continue
		}
		// graylog itself trims a message and drops the control characters before it.
		trim := func(s string) string { return strings.TrimFunc(s, func(r rune) bool { return r <= ' ' }) }
		if trim(row.line) != trim(m.Text) {
			t.Errorf("%s: line %.80q, want %.80q", m.ID, row.line, m.Text)
		}
		if at, err := m.At.Float64(); err != nil || row.at != int64(at*1000+0.5) {
			t.Errorf("%s: time %d, want %s", m.ID, row.at, m.At)
		}
	}
	if got := rows["t109-fullmsg"].labels["full_message"]; got != "full\nstack\ntrace" {
		t.Errorf("full_message = %q", got)
	}
	if scanner.Err() != nil || sent < 150 || len(rows) != sent {
		t.Fatalf("%d rows for %d messages (%v)", len(rows), sent, scanner.Err())
	}
}

// whatever value a row shows, a query for that value finds exactly the rows
// that show it, and a metric counts them.
func TestHardMessagesAnswerTheirOwnValues(t *testing.T) {
	lab := newTestLab()
	const all = `facility=~"torture.*"`
	rows := hardRows(t, lab, bob, "{"+all+"}", bobWindow)
	check := func(query string, want func(hardRow) bool) {
		t.Helper()
		found := hardRows(t, lab, bob, query, bobWindow)
		for tid, row := range rows {
			if _, ok := found[tid]; ok != want(row) {
				t.Errorf("%.200s: %s found %v, want %v", query, tid, ok, want(row))
			}
		}
	}
	for _, label := range []string{"service_name", "host", "level", "facility"} {
		counts := map[string]float64{}
		for _, row := range rows {
			counts[row.labels[label]]++
		}
		for value := range counts {
			check("{"+all+","+label+"="+strconv.Quote(value)+"}", func(r hardRow) bool { return r.labels[label] == value })
		}
		end := Window{From: bobWindow.To, To: bobWindow.To}
		series, err := lab.DSSeries(t.Context(), bob, dsGrayloki, "sum by ("+label+") (count_over_time({"+all+"}[1h]))", end, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		want := Series{}
		for value, n := range counts {
			labels := map[string]string{label: value}
			if value == "" {
				labels = nil
			}
			want[seriesKey(labels)] = map[int64]float64{bobWindow.To.UnixMilli(): n}
		}
		if diff := diffSeries(want, series); diff != "" {
			t.Errorf("count by %s: %s", label, diff)
		}
	}
	for tid, row := range rows {
		if strings.Contains(tid, "-msg-") && len(row.line) < 2000 {
			check("{"+all+"} |= "+strconv.Quote(row.line), func(r hardRow) bool { return strings.Contains(r.line, row.line) })
		}
	}
}

func TestHardIndexSets(t *testing.T) {
	lab := newTestLab()
	tids := func(query string) []string {
		return slices.Sorted(maps.Keys(hardRows(t, lab, carol, query, carolWindow)))
	}
	for query, want := range map[string][]string{
		// each is stored once in every index set of its streams.
		`{facility="copied"}`:                       {"copied-1", "copied-2", "copied-3", "copied-4", "copied-5"},
		`{service_name="svc-b"}`:                    {"array-1", "array-2", "array-3"},
		`{service_name!="svc-b",facility="arrays"}`: nil,
		`{facility="arrays"} | tags="x"`:            {"array-1", "array-2", "array-3"},
		// the codes are [200,404] and the dashes ["-","x"].
		`{facility="lists"} | codes=404 | __error__=""`:               {"list-1", "list-2"},
		`{facility="lists"} | codes!=404`:                             nil,
		`{facility="lists"} | dashes!=""`:                             {"list-1", "list-2"},
		`{facility="lists"} | dashes=""`:                              nil,
		`{facility="lists"} | drop dashes | dashes="x"`:               nil,
		`{facility="level-text",level=~"error|warn"}`:                 {"level-Error", "level-warning"},
		`{facility="level-text",level="unknown"}`:                     {"level-strange"},
		`{facility=~"wide-.*"}`:                                       {"wide-a", "wide-b"},
		`{facility=~".+"} | wide_b_long_descriptive_field_8_99="v99"`: {"wide-b"},
	} {
		if got := tids(query); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", query, got, want)
		}
	}
	for tid, row := range hardRows(t, lab, carol, `{facility=~"wide-.*"}`, carolWindow) {
		n := 0
		for name := range row.labels {
			if strings.HasPrefix(name, "wide_") {
				n++
			}
		}
		if n != 900 {
			t.Errorf("%s has %d of its 900 fields", tid, n)
		}
	}
	// the copies that graylog keeps for a stream carol cannot read do not show.
	for query, want := range map[string]float64{
		`sum(count_over_time({facility="half-hidden"}[1h]))`:           3,
		`sum(count_over_time({facility="lists"} | codes=404 [1h]))`:    2,
		`sum(count_over_time({facility="lists"} | dashes=~".+" [1h]))`: 2,
	} {
		series, err := lab.DSSeries(t.Context(), carol, dsGrayloki, query, Window{From: carolWindow.To, To: carolWindow.To}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if got := series[seriesKey(nil)][carolWindow.To.UnixMilli()]; got != want {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
	stats := acceptanceResource(t, lab, carol, "index/stats", acceptanceRange(carolWindow, `{facility="half-hidden"}`))
	if !strings.Contains(string(stats), `"entries":3`) {
		t.Errorf("index/stats: %s", stats)
	}
	// carol's graylog time zone shifts the buckets of graylog by half an hour.
	for _, window := range []string{"1h", "2h"} {
		step, err := time.ParseDuration(window)
		if err != nil {
			t.Fatal(err)
		}
		at := carolWindow.To.Add(step - 1).Truncate(step)
		series, err := lab.DSSeries(t.Context(), carol, dsGrayloki, `sum by (facility) (count_over_time({facility=~"copied|level-text"}[`+window+`]))`, Window{From: at, To: at}, step)
		if err != nil {
			t.Fatal(err)
		}
		for facility, n := range map[string]float64{"copied": 5, "level-text": 6} {
			if got := series[seriesKey(map[string]string{"facility": facility})][at.UnixMilli()]; got != n {
				t.Errorf("%s in %s: %v, want %v", facility, window, got, n)
			}
		}
	}
}

func TestHardMessagesStayPrivate(t *testing.T) {
	lab := newTestLab()
	for _, w := range []Window{bobWindow, carolWindow} {
		for _, query := range []string{`{facility=~"torture.*"}`, `{facility=~"copied|arrays|level-text|wide-.*"}`, `{service_name=~".+"} | tid!=""`} {
			if rows := hardRows(t, lab, alice, query, w); len(rows) != 0 {
				t.Errorf("alice reads %d rows of %s", len(rows), query)
			}
		}
		for _, path := range []string{"label/graylog_stream/values", "label/service_name/values", "label/facility/values", "detected_labels"} {
			body, err := lab.Resource(t.Context(), alice, dsGrayloki, path, w)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"torture", "Twin", "copy-", "svc", "wide-"} {
				if strings.Contains(string(body), secret) {
					t.Errorf("alice reads %q in %s", secret, path)
				}
			}
		}
	}
}
