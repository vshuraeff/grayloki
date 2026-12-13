//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	allLogs     = `{service_name=~".+"}`
	appLogs     = `{service_name=~".+", facility="app"}`
	countAll    = `sum by (service_name) (count_over_time({service_name=~".+"}[1m]))`
	countApp    = `sum by (service_name) (count_over_time({service_name=~".+", facility="app"}[1m]))`
	countStep   = time.Minute
	auditPrefix = "AUDIT "
)

var (
	alice = labUser("alice")
	bob   = labUser("bob")
)

// fixture is the lab client with the seeded window and the per-user Graylog oracles.
type fixture struct {
	lab    *Lab
	window Window
}

func newTestLab() *Lab {
	return newLab(ConfigFromEnv(os.Getenv), &http.Client{Timeout: 30 * time.Second})
}

// newFixture takes the window from the seed anchor and checks that both stores hold every fixture id before
// any comparison, so a store that lost rows cannot hide them by shrinking the compared range.
func newFixture(t *testing.T) fixture {
	t.Helper()
	ctx := t.Context()
	lab := newTestLab()
	w, err := lab.SeedWindow()
	if err != nil {
		t.Fatalf("seed window: %v", err)
	}
	t.Logf("seed window %s .. %s", w.From.Format(time.RFC3339), w.To.Format(time.RFC3339))
	f := fixture{lab: lab, window: w}
	gl, err := lab.GraylogAdmin().Messages(ctx, w)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if m := missingIDs(gl); len(m) != 0 {
		t.Fatalf("graylog (admin) lacks %d of %d fixture ids in the seed window: %v; run lab/seed.sh", len(m), seedCount+1, m)
	}
	if m := missingIDs(f.lokiLines(ctx, t, allLogs)); len(m) != 0 {
		t.Fatalf("loki lacks %d of %d fixture ids in the seed window: %v; run lab/seed.sh", len(m), seedCount+1, m)
	}
	return f
}

func entryByID(entries []LogEntry, id string) (LogEntry, bool) {
	for _, e := range entries {
		if e.ID == id {
			return e, true
		}
	}
	return LogEntry{}, false
}

func (f fixture) graylogLines(ctx context.Context, t *testing.T, login string) []LogEntry {
	t.Helper()
	s, err := f.lab.GraylogLogin(ctx, login)
	if err != nil {
		t.Fatalf("%v", err)
	}
	lines, err := s.Messages(ctx, f.window)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return lines
}

func (f fixture) lokiLines(ctx context.Context, t *testing.T, expr string) []LogEntry {
	t.Helper()
	lines, err := f.lab.LokiLogs(ctx, expr, f.window)
	if err != nil {
		t.Fatalf("loki %s: %v", expr, err)
	}
	return lines
}

func (f fixture) lokiSeries(ctx context.Context, t *testing.T, expr string) (Series, Window) {
	t.Helper()
	w := f.window.align(countStep)
	s, err := f.lab.LokiSeries(ctx, expr, w, countStep)
	if err != nil {
		t.Fatalf("loki %s: %v", expr, err)
	}
	return s, w
}

// TestOracleGraylogMatchesLoki checks the two oracles against each other: what each user's Graylog session
// reads must be what real Loki holds for the equivalent selector, over the seeded window.
func TestOracleGraylogMatchesLoki(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	aliceLines := f.graylogLines(ctx, t, alice.Login)
	bobLines := f.graylogLines(ctx, t, bob.Login)

	if len(aliceLines) == 0 {
		t.Fatal("alice reads no messages in graylog")
	}
	if n := len(linesWithPrefix(aliceLines, auditPrefix)); n != 0 {
		t.Errorf("alice's graylog session reads %d audit lines, want 0", n)
	}
	if n := len(linesWithPrefix(bobLines, auditPrefix)); n == 0 {
		t.Error("bob's graylog session reads no audit lines, want some")
	}
	if d := diffLogs(f.lokiLines(ctx, t, appLogs), aliceLines); d != "" {
		t.Errorf("alice's graylog lines differ from loki %s: %s", appLogs, d)
	}
	if d := diffLogs(f.lokiLines(ctx, t, allLogs), bobLines); d != "" {
		t.Errorf("bob's graylog lines differ from loki %s: %s", allLogs, d)
	}
}

// TestOracleDualStreamMembership checks the fixture that sits in two streams through each user's own
// Graylog session: bob reads both app and app-errors, alice only app, empty titles dropped.
func TestOracleDualStreamMembership(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	for _, c := range []struct {
		user string
		want []string
	}{{bob.Login, []string{"app", "app-errors"}}, {alice.Login, []string{"app"}}} {
		e, ok := entryByID(f.graylogLines(ctx, t, c.user), dualID)
		if !ok {
			t.Errorf("%s's graylog session does not read %s", c.user, dualID)
			continue
		}
		if !reflect.DeepEqual(e.Streams, c.want) {
			t.Errorf("%s reads %s in streams %v, want %v", c.user, dualID, e.Streams, c.want)
		}
	}
}

// TestOracleGrafanaHelpersAgainstLoki runs the Grafana helpers on the sniffer datasource, which forwards to
// real Loki, so a pass shows that frame parsing and step alignment agree with the direct Loki queries.
func TestOracleGrafanaHelpersAgainstLoki(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	got, err := f.lab.DSLogs(ctx, alice, dsSniffed, allLogs, f.window)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if d := diffLogs(f.lokiLines(ctx, t, allLogs), got); d != "" {
		t.Errorf("grafana logs via %s differ from loki: %s", dsSniffed, d)
	}

	want, w := f.lokiSeries(ctx, t, countAll)
	series, err := f.lab.DSSeries(ctx, alice, dsSniffed, countAll, w, countStep)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if len(want) == 0 {
		t.Error("loki returned no series for the count query")
	}
	if d := diffSeries(want, series); d != "" {
		t.Errorf("grafana series via %s differ from loki: %s", dsSniffed, d)
	}

	h, err := f.lab.Health(ctx, alice, dsSniffed)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if h.Status != "OK" {
		t.Errorf("health of %s: status %q, message %q, want OK", dsSniffed, h.Status, h.Message)
	}
	labels, err := f.lab.Resource(ctx, alice, dsSniffed, "labels", f.window)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(string(labels), "service_name") {
		t.Errorf("labels resource of %s lacks service_name: %s", dsSniffed, excerpt(labels))
	}
}

// TestFacadeDatasourceHealth expects the grayloki datasource to pass Grafana's Save and test as alice.
func TestFacadeDatasourceHealth(t *testing.T) {
	h, err := newTestLab().Health(t.Context(), alice, dsGrayloki)
	if err != nil {
		t.Fatalf("grayloki datasource health check failed: %v", err)
	}
	if h.Status != "OK" {
		t.Fatalf("grayloki datasource health: status %q, message %q, want status OK", h.Status, h.Message)
	}
}

// TestFacadeLogsMatchGraylog expects each user to see through grayloki exactly the lines that user's own
// Graylog session returns for the seeded window.
func TestFacadeLogsMatchGraylog(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	for _, u := range []User{alice, bob} {
		t.Run(u.Login, func(t *testing.T) {
			want := f.graylogLines(ctx, t, u.Login)
			got, err := f.lab.DSLogs(ctx, u, dsGrayloki, allLogs, f.window)
			if err != nil {
				t.Fatalf("grayloki log query as %s failed: %v", u.Login, err)
			}
			if d := diffLogs(want, got); d != "" {
				t.Fatalf("grayloki lines as %s differ from the graylog session: %s", u.Login, d)
			}
		})
	}
}

// TestFacadeAuditHiddenFromAlice expects alice to get lines through grayloki yet never an audit line.
func TestFacadeAuditHiddenFromAlice(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	got, err := f.lab.DSLogs(ctx, alice, dsGrayloki, allLogs, f.window)
	if err != nil {
		t.Fatalf("grayloki log query as alice failed: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("grayloki returned no lines to alice, so the absence of audit lines proves nothing")
	}
	if audit := linesWithPrefix(got, auditPrefix); len(audit) != 0 {
		t.Fatalf("grayloki showed alice %d audit lines, first: %s", len(audit), audit[0].Line)
	}
	direct, err := f.lab.DSLogs(ctx, alice, dsGrayloki, `{graylog_stream="audit"}`, f.window)
	if err != nil {
		t.Fatalf("grayloki audit-stream query as alice failed: %v", err)
	}
	if len(direct) != 0 {
		t.Fatalf("grayloki returned %d lines to alice for {graylog_stream=\"audit\"}, want none", len(direct))
	}
}

// TestFacadeCountOverTimeMatchesLoki expects a metric query through grayloki to equal the same query on real
// Loki. Real Loki has no permissions: bob reads every stream, alice only facility app.
func TestFacadeCountOverTimeMatchesLoki(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	for _, c := range []struct {
		user User
		loki string
	}{{bob, countAll}, {alice, countApp}} {
		t.Run(c.user.Login, func(t *testing.T) {
			want, w := f.lokiSeries(ctx, t, c.loki)
			if len(want) == 0 {
				t.Fatalf("loki returned no series for %s", c.loki)
			}
			got, err := f.lab.DSSeries(ctx, c.user, dsGrayloki, countAll, w, countStep)
			if err != nil {
				t.Fatalf("grayloki metric query as %s failed: %v", c.user.Login, err)
			}
			if d := diffSeries(want, got); d != "" {
				t.Fatalf("grayloki series as %s differ from loki (total want %g, got %g): %s", c.user.Login, sumValues(want), sumValues(got), d)
			}
		})
	}
}
