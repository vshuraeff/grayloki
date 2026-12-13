//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// tailLines is what one tail socket delivered: each line with the time it arrived.
type tailLines struct {
	lines chan tailLine
}

type tailLine struct {
	line string
	at   time.Time
}

// openTail opens /loki/api/v1/tail on the datasource through Grafana's data proxy as the user, the path the
// Grafana frontend uses for live tailing, and streams every received line into the returned channel.
func (l *Lab) openTail(ctx context.Context, t *testing.T, u User, uid, query string) *tailLines {
	t.Helper()
	q := url.Values{}
	q.Set("query", query)
	target := "ws" + strings.TrimPrefix(l.cfg.GrafanaURL, "http") + "/api/datasources/proxy/uid/" + url.PathEscape(uid) + "/loki/api/v1/tail?" + q.Encode()
	conn, resp, err := websocket.Dial(ctx, target, &websocket.DialOptions{HTTPClient: l.hc, HTTPHeader: basicAuth(u.Login, u.Password)})
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("tail %s as %s: status %d: %v", uid, u.Login, status, err)
	}
	t.Cleanup(func() { conn.CloseNow() })
	out := &tailLines{lines: make(chan tailLine, 1024)}
	go func() {
		defer close(out.lines)
		for {
			_, payload, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var frame struct {
				Streams []struct {
					Values [][]json.RawMessage `json:"values"`
				} `json:"streams"`
			}
			if err := json.Unmarshal(payload, &frame); err != nil {
				t.Errorf("tail %s as %s: undecodable frame: %v: %s", uid, u.Login, err, excerpt(payload))
				return
			}
			for _, s := range frame.Streams {
				for _, v := range s.Values {
					var line string
					if len(v) > 1 && json.Unmarshal(v[1], &line) == nil {
						out.lines <- tailLine{line: line, at: time.Now()}
					}
				}
			}
		}
	}()
	return out
}

// sendGELF pushes one message to the lab's GELF HTTP input.
func (l *Lab) sendGELF(ctx context.Context, msg map[string]any) error {
	target := os.Getenv("E2E_GELF_URL")
	if target == "" {
		target = "http://172.31.77.10:12201/gelf"
	}
	status, b, err := l.do(ctx, "POST", target, nil, msg)
	if err != nil {
		return err
	}
	if status != http.StatusAccepted {
		return fmt.Errorf("gelf input: status %d: %s", status, excerpt(b))
	}
	return nil
}

// TestFacadeTailHidesAudit tails one probe through Grafana as alice and as bob, then pushes one probe line to the
// app stream and then one to the audit stream, in that order so bob's cursor cannot pass the audit line first.
// Alice must get the app line within tailDeliveryBound and never the audit line; bob getting the audit line shows
// it was searchable while alice's socket was open.
// tailDeliveryBound is how long a pushed line may take to reach a tail socket: Graylog's indexing delay (up to
// about 2 s measured on the lab), one GRAYLOKI_TAIL_POLL interval (1 s in the lab) and the rest as margin.
const tailDeliveryBound = 5 * time.Second

func TestFacadeTailHidesAudit(t *testing.T) {
	ctx := t.Context()
	lab := newTestLab()
	probe := fmt.Sprintf("tail-probe-%d", time.Now().UnixNano())
	query := fmt.Sprintf("{service_name=\"tail-probe\"} |= %q", probe)
	aliceTail := lab.openTail(ctx, t, alice, dsGrayloki, query)
	bobTail := lab.openTail(ctx, t, bob, dsGrayloki, query)

	appLine, auditLine := "TAIL PROBE app "+probe, "TAIL PROBE audit "+probe
	sent := time.Now()
	for _, m := range []struct{ facility, line string }{{"app", appLine}, {"audit", auditLine}} {
		err := lab.sendGELF(ctx, map[string]any{
			"version": "1.1", "host": "tail-probe", "short_message": m.line,
			"_service": "tail-probe", "_facility": m.facility, "_tail_probe": probe,
		})
		if err != nil {
			t.Fatalf("send %s probe: %v", m.facility, err)
		}
	}

	var aliceApp, bobAudit time.Time
	deadline := time.After(10 * time.Second)
	for aliceApp.IsZero() || bobAudit.IsZero() {
		select {
		case l, ok := <-aliceTail.lines:
			if !ok {
				t.Fatal("alice's tail socket closed")
			}
			switch l.line {
			case auditLine:
				t.Fatalf("alice received the audit line %q", l.line)
			case appLine:
				aliceApp = l.at
			}
		case l, ok := <-bobTail.lines:
			if !ok {
				t.Fatal("bob's tail socket closed")
			}
			if l.line == auditLine {
				bobAudit = l.at
			}
		case <-deadline:
			t.Fatalf("after 10 s: alice app line at %v, bob audit line at %v", aliceApp, bobAudit)
		}
	}
	t.Logf("alice got the app line after %v, bob the audit line after %v", aliceApp.Sub(sent), bobAudit.Sub(sent))
	if d := aliceApp.Sub(sent); d > tailDeliveryBound {
		t.Errorf("alice got the app line after %v, want at most %v", d, tailDeliveryBound)
	}
	// two more polls on alice's socket after bob saw the audit line.
	settle := time.After(2500 * time.Millisecond)
	for {
		select {
		case l, ok := <-aliceTail.lines:
			if !ok {
				t.Fatal("alice's tail socket closed")
			}
			if l.line == auditLine {
				t.Fatalf("alice received the audit line %q", l.line)
			}
		case <-settle:
			return
		}
	}
}
