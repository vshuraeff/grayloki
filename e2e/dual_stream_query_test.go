//go:build e2e

package e2e

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFacadeDualStreamQuery(t *testing.T) {
	lab := newTestLab()
	window, err := lab.SeedWindow()
	if err != nil {
		t.Fatal(err)
	}
	const line = "DUALSTREAM probe error"
	const logs = allLogs + ` |= "` + line + `"`
	const counts = "sum(count_over_time(" + logs + " [1m]))"
	dualTime := window.To.Add(-seedMargin)
	metricWindow := Window{From: dualTime.Add(time.Second), To: dualTime.Add(2 * time.Second)}
	wantCounts := Series{seriesKey(nil): {
		metricWindow.From.UnixMilli(): 1,
		metricWindow.To.UnixMilli():   1,
	}}
	for _, tc := range []struct {
		user    User
		streams []string
	}{
		{alice, []string{"app"}},
		{bob, []string{"app", "app-errors"}},
	} {
		t.Run(tc.user.Login, func(t *testing.T) {
			t.Run("logs", func(t *testing.T) {
				frames, err := lab.queryFrames(t.Context(), tc.user, dsGrayloki, logs, window, 0)
				if err != nil {
					t.Fatal(err)
				}
				var memberships []string
				for _, frame := range frames {
					lineIndex, labelsIndex := frame.fieldIndex("Line"), frame.fieldIndex("labels")
					if lineIndex < 0 || labelsIndex < 0 {
						t.Fatal("log frame lacks Line or labels column")
					}
					var lines []string
					if err := frame.column(lineIndex, &lines); err != nil {
						t.Fatalf("decode line column: %v", err)
					}
					var labels []map[string]string
					if err := frame.column(labelsIndex, &labels); err != nil {
						t.Fatalf("decode labels column: %v", err)
					}
					if len(lines) != len(labels) {
						t.Fatalf("frame has %d lines and %d label sets", len(lines), len(labels))
					}
					for i, text := range lines {
						if text != line || labels[i]["seed_id"] != dualID {
							t.Fatalf("unexpected line %q with seed id %q", text, labels[i]["seed_id"])
						}
						memberships = append(memberships, labels[i]["graylog_streams"])
					}
				}
				if len(memberships) != 1 {
					t.Fatalf("got %d copies of %s, want one", len(memberships), dualID)
				}
				got := strings.Split(memberships[0], ",")
				slices.Sort(got)
				if !slices.Equal(got, tc.streams) {
					t.Fatalf("graylog_streams = %q, want %q", got, tc.streams)
				}
			})
			t.Run("count_over_time", func(t *testing.T) {
				got, err := lab.DSSeries(t.Context(), tc.user, dsGrayloki, counts, metricWindow, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				if diff := diffSeries(wantCounts, got); diff != "" {
					t.Fatalf("dual-stream count: %s", diff)
				}
			})
		})
	}
}
