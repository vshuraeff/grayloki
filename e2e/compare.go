//go:build e2e

package e2e

import (
	"fmt"
	"sort"
	"strings"
)

// LogEntry is one log line with its fixture id (seed_id), its timestamp in milliseconds, the precision
// Graylog keeps, and, when the source reports them, the readable stream titles of a Graylog message.
type LogEntry struct {
	ID      string
	TS      int64
	Line    string
	Streams []string
}

func (e LogEntry) key() string { return fmt.Sprintf("%s %d %s", e.ID, e.TS, e.Line) }

// Series maps a label set, rendered by seriesKey, to its samples by timestamp in milliseconds.
type Series map[string]map[int64]float64

func seriesKey(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%q", k, labels[k])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func linesWithPrefix(entries []LogEntry, prefix string) []LogEntry {
	var out []LogEntry
	for _, e := range entries {
		if strings.HasPrefix(e.Line, prefix) {
			out = append(out, e)
		}
	}
	return out
}

// diffLogs compares two entry lists as multisets of (id, timestamp, line) and describes the difference, empty when equal.
func diffLogs(want, got []LogEntry) string {
	count := map[string]int{}
	for _, e := range want {
		count[e.key()]++
	}
	for _, e := range got {
		count[e.key()]--
	}
	var missing, extra []string
	for k, n := range count {
		switch {
		case n > 0:
			missing = append(missing, fmt.Sprintf("%dx %s", n, k))
		case n < 0:
			extra = append(extra, fmt.Sprintf("%dx %s", -n, k))
		}
	}
	if len(missing) == 0 && len(extra) == 0 {
		return ""
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return fmt.Sprintf("want %d entries, got %d; missing %d: %s; unexpected %d: %s",
		len(want), len(got), len(missing), sample(missing), len(extra), sample(extra))
}

// diffSeries compares two series sets sample by sample and describes the difference, empty when equal.
func diffSeries(want, got Series) string {
	var diffs []string
	for k, ws := range want {
		gs, ok := got[k]
		if !ok {
			diffs = append(diffs, fmt.Sprintf("series %s missing (%d samples wanted)", k, len(ws)))
			continue
		}
		for ts, wv := range ws {
			if gv, ok := gs[ts]; !ok {
				diffs = append(diffs, fmt.Sprintf("series %s at %d: want %g, sample missing", k, ts, wv))
			} else if gv != wv {
				diffs = append(diffs, fmt.Sprintf("series %s at %d: want %g, got %g", k, ts, wv, gv))
			}
		}
		for ts, gv := range gs {
			if _, ok := ws[ts]; !ok {
				diffs = append(diffs, fmt.Sprintf("series %s at %d: unexpected sample %g", k, ts, gv))
			}
		}
	}
	for k, gs := range got {
		if _, ok := want[k]; !ok {
			diffs = append(diffs, fmt.Sprintf("series %s unexpected (%d samples)", k, len(gs)))
		}
	}
	if len(diffs) == 0 {
		return ""
	}
	sort.Strings(diffs)
	return fmt.Sprintf("%d differences: %s", len(diffs), sample(diffs))
}

func sample(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	const most = 5
	if len(items) > most {
		return strings.Join(items[:most], "; ") + fmt.Sprintf("; ... %d more", len(items)-most)
	}
	return strings.Join(items, "; ")
}

func sumValues(s Series) float64 {
	var total float64
	for _, samples := range s {
		for _, v := range samples {
			total += v
		}
	}
	return total
}
