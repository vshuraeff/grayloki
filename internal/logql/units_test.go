package logql

import (
	"testing"
	"time"
)

func TestParseRangeDuration(t *testing.T) {
	ok := map[string]time.Duration{
		"0":     0,
		"5m":    5 * time.Minute,
		"1h30m": 90 * time.Minute,
		"1d":    24 * time.Hour,
		"1w":    7 * 24 * time.Hour,
		"1y":    365 * 24 * time.Hour,
		"90s":   90 * time.Second,
		"250ms": 250 * time.Millisecond,
		"1d12h": 36 * time.Hour,
		"2h1ms": 2*time.Hour + time.Millisecond,
		"0s":    0,
	}
	for in, want := range ok {
		got, err := parseRangeDuration(in)
		if err != nil || got != want {
			t.Errorf("parseRangeDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "m", "5", "1.5s", "1m1h", "1h1h", "5us", "-5m", " 5m", "5m ", "300y", "99999999999999999d"} {
		if _, err := parseRangeDuration(in); err == nil {
			t.Errorf("parseRangeDuration(%q) succeeded, want an error", in)
		}
	}
}

func TestParseDurationToken(t *testing.T) {
	tests := map[string]time.Duration{
		"5m":    5 * time.Minute,
		"1.5h":  90 * time.Minute,
		"-5s":   -5 * time.Second,
		"500us": 500 * time.Microsecond,
		"5µs":   5 * time.Microsecond,
		"7ns":   7,
		"1d":    24 * time.Hour,
	}
	for in, want := range tests {
		if got, err := parseDurationToken(in); err != nil || got != want {
			t.Errorf("parseDurationToken(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := parseDurationToken("1.5d"); err == nil {
		t.Error("1.5d accepted")
	}
}

func TestParseBytes(t *testing.T) {
	ok := map[string]uint64{
		"5B":                    5,
		"1kB":                   1000,
		"1KB":                   1000,
		"1k":                    1000,
		"1KiB":                  1024,
		"1.5GB":                 1_500_000_000,
		"2MiB":                  2 << 20,
		"3TB":                   3_000_000_000_000,
		"18446744073709551615B": 1<<64 - 1,
	}
	for in, want := range ok {
		if got, err := parseBytes(in); err != nil || got != want {
			t.Errorf("parseBytes(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"5Bi", "1kb2", "18446744073709551616B", "1.5.5B", "x", "5ZB"} {
		if _, err := parseBytes(in); err == nil {
			t.Errorf("parseBytes(%q) succeeded, want an error", in)
		}
	}
}

func TestFormatRangeDuration(t *testing.T) {
	tests := map[time.Duration]string{
		0:                                  "0s",
		5 * time.Minute:                    "5m",
		90 * time.Second:                   "1m30s",
		24 * time.Hour:                     "1d",
		7 * 24 * time.Hour:                 "1w",
		8 * 24 * time.Hour:                 "8d",
		365 * 24 * time.Hour:               "1y",
		366 * 24 * time.Hour:               "366d",
		2*time.Hour + 500*time.Millisecond: "2h500ms",
		1500 * time.Microsecond:            "1ms",
		-time.Hour:                         "-1h",
	}
	for in, want := range tests {
		if got := formatRangeDuration(in); got != want {
			t.Errorf("formatRangeDuration(%v) = %q, want %q", in, got, want)
		}
	}
}
