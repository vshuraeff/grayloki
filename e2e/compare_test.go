//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

func TestDiffLogs(t *testing.T) {
	a := LogEntry{ID: "id-a", TS: 1, Line: "x"}
	b := LogEntry{ID: "id-b", TS: 2, Line: "y"}
	for _, c := range []struct {
		name      string
		want, got []LogEntry
		contains  string
	}{
		{"equal", []LogEntry{a, b}, []LogEntry{b, a}, ""},
		{"missing", []LogEntry{a, b}, []LogEntry{a}, "missing 1: 1x id-b 2 y"},
		{"unexpected", []LogEntry{a}, []LogEntry{a, b}, "unexpected 1: 1x id-b 2 y"},
		{"duplicate counted", []LogEntry{a}, []LogEntry{a, a}, "unexpected 1: 1x id-a 1 x"},
		{"timestamp differs", []LogEntry{a}, []LogEntry{{ID: "id-a", TS: 3, Line: "x"}}, "missing 1"},
		{"id differs", []LogEntry{a}, []LogEntry{{ID: "id-c", TS: 1, Line: "x"}}, "missing 1: 1x id-a 1 x"},
		{"streams are not compared", []LogEntry{a}, []LogEntry{{ID: "id-a", TS: 1, Line: "x", Streams: []string{"app"}}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := diffLogs(c.want, c.got)
			if (d == "") != (c.contains == "") || !strings.Contains(d, c.contains) {
				t.Fatalf("diffLogs = %q, want it to contain %q", d, c.contains)
			}
		})
	}
}

func TestMissingIDs(t *testing.T) {
	var all []LogEntry
	for _, id := range fixtureIDs() {
		all = append(all, LogEntry{ID: id})
	}
	if m := missingIDs(all); len(m) != 0 {
		t.Fatalf("missingIDs of the full set = %v, want none", m)
	}
	if got := len(fixtureIDs()); got != seedCount+1 {
		t.Fatalf("%d fixture ids, want %d", got, seedCount+1)
	}
	m := missingIDs(all[1 : len(all)-1])
	if len(m) != 2 || m[0] != "dualstream-0001" || m[1] != "seed-0001" {
		t.Fatalf("missingIDs = %v, want [dualstream-0001 seed-0001]", m)
	}
}

func TestDiffSeries(t *testing.T) {
	want := Series{seriesKey(map[string]string{"service_name": "web"}): {1000: 2, 2000: 3}}
	if d := diffSeries(want, want); d != "" {
		t.Fatalf("equal series differ: %s", d)
	}
	got := Series{seriesKey(map[string]string{"service_name": "web"}): {1000: 2, 2000: 4, 3000: 1}}
	d := diffSeries(want, got)
	for _, s := range []string{`at 2000: want 3, got 4`, `at 3000: unexpected sample 1`} {
		if !strings.Contains(d, s) {
			t.Errorf("diffSeries = %q, want it to contain %q", d, s)
		}
	}
	if d := diffSeries(want, Series{}); !strings.Contains(d, "missing") {
		t.Errorf("diffSeries on empty = %q, want a missing series", d)
	}
}
