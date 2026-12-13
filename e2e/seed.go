//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// the fixtures lab/seed.sh sends: seed-0001..seed-0300 at anchor+k*12s and dualstream-0001 after them.
const (
	seedCount  = 300
	seedStep   = 12 * time.Second
	seedMargin = time.Minute
	dualID     = "dualstream-0001"
)

func fixtureIDs() []string {
	ids := make([]string, 0, seedCount+1)
	for i := 1; i <= seedCount; i++ {
		ids = append(ids, fmt.Sprintf("seed-%04d", i))
	}
	return append(ids, dualID)
}

// SeedWindow is the absolute range of the fixtures, from the anchor seed.sh stored plus a margin on both
// sides; it does not depend on what any store under test holds.
func (l *Lab) SeedWindow() (Window, error) {
	b, err := os.ReadFile(l.cfg.SeedAnchor)
	if err != nil {
		return Window{}, fmt.Errorf("read seed anchor: %v; run lab/seed.sh", err)
	}
	anchor, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	if err != nil {
		return Window{}, fmt.Errorf("seed anchor %s: %v", l.cfg.SeedAnchor, err)
	}
	return Window{From: anchor.Add(-seedMargin), To: anchor.Add(seedCount*seedStep + seedMargin)}, nil
}

// missingIDs lists the fixture ids that no entry carries.
func missingIDs(entries []LogEntry) []string {
	have := map[string]bool{}
	for _, e := range entries {
		have[e.ID] = true
	}
	var out []string
	for _, id := range fixtureIDs() {
		if !have[id] {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}
