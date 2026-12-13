//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"grayloki/internal/graylog"
)

func TestFacadeAuditShareRevocation(t *testing.T) {
	if os.Getenv("E2E_REVOKE_AUDIT_SHARE") != "1" {
		t.Skip("set E2E_REVOKE_AUDIT_SHARE=1 during an exclusive lab slot to test and restore Bob's audit share")
	}
	ctx := t.Context()
	lab := newTestLab()
	window, err := lab.SeedWindow()
	if err != nil {
		t.Fatal(err)
	}
	admin := lab.GraylogAdmin()
	raw, err := lab.doOK(ctx, http.MethodGet, lab.cfg.GraylogURL+"/api/streams", admin.auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	streams := acceptanceDecode[struct{ Streams []graylog.Stream }](t, raw).Streams
	var streamID string
	for _, stream := range streams {
		if stream.Title == "audit" {
			if streamID != "" || stream.ID == "" {
				t.Fatal("expected one audit stream with an ID")
			}
			streamID = stream.ID
		}
	}
	if streamID == "" {
		t.Fatal("audit stream missing")
	}
	raw, err = lab.doOK(ctx, http.MethodGet, lab.cfg.GraylogURL+"/api/users/"+url.PathEscape(bob.Login), admin.auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	userID := acceptanceDecode[struct{ ID string }](t, raw).ID
	if userID == "" {
		t.Fatal("Bob's Graylog user ID is missing")
	}
	grantee := "grn::::user:" + userID
	shareURL := lab.cfg.GraylogURL + "/api/authz/shares/entities/" + url.PathEscape("grn::::stream:"+streamID)
	before, err := admin.auditShareState(ctx, shareURL)
	if err != nil {
		t.Fatal(err)
	}
	if before[grantee] != "view" {
		t.Fatal("Bob's seeded view capability for audit is missing")
	}
	reduced := maps.Clone(before)
	delete(reduced, grantee)

	original, err := lab.DSLogs(ctx, bob, dsGrayloki, allLogs, window)
	if err != nil {
		t.Fatal(err)
	}
	memberships, err := admin.Messages(ctx, window)
	if err != nil {
		t.Fatal(err)
	}
	auditOnly := make(map[string]bool)
	for _, line := range memberships {
		if slices.Equal(line.Streams, []string{"audit"}) {
			auditOnly[line.ID] = true
		}
	}
	var remaining []LogEntry
	for _, line := range original {
		if !auditOnly[line.ID] {
			remaining = append(remaining, line)
		}
	}
	revokedCount := len(original) - len(remaining)
	if revokedCount == 0 || len(remaining) == 0 {
		t.Fatal("Bob's baseline must include audit-only rows and rows in his other streams")
	}
	update := func(ctx context.Context, shares map[string]string) error {
		_, err := lab.doOK(ctx, http.MethodPost, shareURL, admin.auth, map[string]any{"selected_grantee_capabilities": shares})
		return err
	}

	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		restoreErr := update(cleanup, before)
		restored, err := admin.auditShareState(cleanup, shareURL)
		if err != nil || !maps.Equal(restored, before) {
			t.Errorf("audit share restoration unverified, update error = %v, readback error = %v", restoreErr, err)
			return
		}
		after, err := lab.DSLogs(cleanup, bob, dsGrayloki, allLogs, window)
		if err != nil {
			t.Errorf("audit capability restored but Bob's facade query failed: %v", err)
			return
		}
		if diff := diffLogs(original, after); diff != "" {
			t.Errorf("audit capability restored but Bob's query differs: %s", diff)
			return
		}
		t.Logf("restored the original audit capabilities and Bob's %d baseline rows", len(original))
	})

	if err := update(ctx, reduced); err != nil {
		t.Fatalf("revoke Bob's audit capability: %v", err)
	}
	revoked, err := admin.auditShareState(ctx, shareURL)
	if err != nil || !maps.Equal(revoked, reduced) {
		t.Fatalf("audit capability readback after revocation did not match, error = %v", err)
	}
	after, err := lab.DSLogs(ctx, bob, dsGrayloki, allLogs, window)
	if err != nil {
		t.Fatal(err)
	}
	if diff := diffLogs(remaining, after); diff != "" {
		t.Fatalf("Bob's next query after revocation differs from the rows in his other streams: %s", diff)
	}
	audit, err := lab.DSLogs(ctx, bob, dsGrayloki, `{graylog_stream="audit"}`, window)
	if err != nil {
		t.Fatal(err)
	}
	if len(audit) != 0 {
		t.Fatalf("revoked audit stream returned %d rows", len(audit))
	}
	t.Logf("Bob's next facade query dropped %d audit-only rows and retained %d rows from other readable streams", revokedCount, len(after))
}

func (s *GraylogSession) auditShareState(ctx context.Context, shareURL string) (map[string]string, error) {
	raw, err := s.lab.doOK(ctx, http.MethodPost, shareURL+"/prepare", s.auth, struct{}{})
	if err != nil {
		return nil, err
	}
	var response struct {
		Shares map[string]string `json:"selected_grantee_capabilities"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, fmt.Errorf("decode audit share response: %w", err)
	}
	if response.Shares == nil {
		return nil, fmt.Errorf("audit share response lacks selected_grantee_capabilities")
	}
	return response.Shares, nil
}
