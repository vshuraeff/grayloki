package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestHour generates one hour and checks what the lab's readers rely on.
func TestHour(t *testing.T) {
	base := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC).Unix()
	ids, services := map[string]bool{}, map[string]int{}
	traces := map[string]map[string]bool{}
	guesses, total := 0, 0
	for sec := base; sec < base+3600; sec++ {
		events := secondEvents(sec, 0.35)
		if !reflect.DeepEqual(events, secondEvents(sec, 0.35)) {
			t.Fatalf("second %d differs between two calls", sec)
		}
		for _, e := range events {
			total++
			if ids[e.id] {
				t.Fatalf("id %s repeats", e.id)
			}
			ids[e.id] = true
			services[e.service]++
			if off := e.at.Sub(time.Unix(sec, 0)); off < 0 || off >= maxEventLifetime || e.at.Nanosecond()%1e6 != 0 {
				t.Fatalf("%s at %v, %v after its second", e.id, e.at, off)
			}
			if _, ok := syslogLevel[e.level]; !ok {
				t.Fatalf("unknown level %q", e.level)
			}
			if (e.service == "auth") != (e.facility == "security") {
				t.Fatalf("%s is in facility %s", e.service, e.facility)
			}
			if trace, ok := e.fields["trace_id"].(string); ok {
				if !strings.Contains(e.line, trace) {
					t.Fatalf("line without its trace id: %s", e.line)
				}
				if traces[trace] == nil {
					traces[trace] = map[string]bool{}
				}
				traces[trace][e.service] = true
			}
			if e.service == "orders" && !json.Valid([]byte(e.line)) {
				t.Fatalf("invalid json: %s", e.line)
			}
			if e.fields["client_ip"] == attackerIP {
				guesses++
			}
		}
	}
	for _, s := range []string{"edge", "gateway", "orders", "inventory", "payments", "notifications", "postgres", "auth", "oddities"} {
		if services[s] == 0 {
			t.Errorf("no line from %s", s)
		}
	}
	longest := 0
	for _, s := range traces {
		longest = max(longest, len(s))
	}
	if longest < 7 || guesses < 300 {
		t.Errorf("longest trace spans %d services, %d password guesses", longest, guesses)
	}
	t.Logf("%d lines, %d traces, by service %v", total, len(traces), services)
}
