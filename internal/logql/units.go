package logql

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func isDigit(r rune) bool { return r >= '0' && r <= '9' }

// promUnit maps a duration unit to its length and its rank; a duration string
// must use units from the largest rank to the smallest, each at most once.
func promUnit(u string) (mult uint64, pos int, ok bool) {
	switch u {
	case "y":
		return uint64(365 * 24 * time.Hour), 1, true
	case "w":
		return uint64(7 * 24 * time.Hour), 2, true
	case "d":
		return uint64(24 * time.Hour), 3, true
	case "h":
		return uint64(time.Hour), 4, true
	case "m":
		return uint64(time.Minute), 5, true
	case "s":
		return uint64(time.Second), 6, true
	case "ms":
		return uint64(time.Millisecond), 7, true
	}
	return 0, 0, false
}

// parseRangeDuration parses the Prometheus duration syntax used inside
// [..] ranges: units y w d h m s ms in descending order, no fractions.
func parseRangeDuration(s string) (time.Duration, error) {
	switch s {
	case "0":
		return 0, nil
	case "":
		return 0, errors.New("empty duration string")
	}
	orig := s
	var dur uint64
	lastPos := 0
	for s != "" {
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == 0 {
			return 0, fmt.Errorf("not a valid duration string: %q", orig)
		}
		v, err := strconv.ParseUint(s[:i], 10, 0)
		if err != nil {
			return 0, fmt.Errorf("not a valid duration string: %q", orig)
		}
		s = s[i:]
		i = 0
		for i < len(s) && (s[i] < '0' || s[i] > '9') {
			i++
		}
		if i == 0 {
			return 0, fmt.Errorf("not a valid duration string: %q", orig)
		}
		u := s[:i]
		s = s[i:]
		mult, pos, ok := promUnit(u)
		if !ok {
			return 0, fmt.Errorf("unknown unit %q in duration %q", u, orig)
		}
		if pos <= lastPos {
			return 0, fmt.Errorf("not a valid duration string: %q", orig)
		}
		lastPos = pos
		if v > (1<<63)/mult {
			return 0, errors.New("duration out of range")
		}
		dur += v * mult
		if dur > math.MaxInt64 {
			return 0, errors.New("duration out of range")
		}
	}
	return time.Duration(dur), nil
}

// parseDurationToken parses a duration literal outside ranges: the range
// syntax first, then Go's time.ParseDuration (fractions, ns, us, negatives).
func parseDurationToken(s string) (time.Duration, error) {
	if d, err := parseRangeDuration(s); err == nil {
		return d, nil
	}
	return time.ParseDuration(s)
}

func isDurationRune(r rune) bool {
	switch r {
	case 'n', 'u', 'µ', 'm', 's', 'h', 'd', 'w', 'y':
		return true
	}
	return false
}

func isBytesRune(r rune) bool {
	switch r {
	case 'B', 'i', 'k', 'K', 'M', 'G', 'T':
		return true
	}
	return false
}

func isUnitTail(r rune, unit func(rune) bool) bool {
	return !unicode.IsSpace(r) && (isDigit(r) || r == '.' || unit(r))
}

func byteUnit(u string) (uint64, bool) {
	switch u {
	case "", "b":
		return 1, true
	case "k", "kb":
		return 1000, true
	case "ki", "kib":
		return 1 << 10, true
	case "m", "mb":
		return 1000 * 1000, true
	case "mi", "mib":
		return 1 << 20, true
	case "g", "gb":
		return 1000 * 1000 * 1000, true
	case "gi", "gib":
		return 1 << 30, true
	case "t", "tb":
		return 1000 * 1000 * 1000 * 1000, true
	case "ti", "tib":
		return 1 << 40, true
	}
	return 0, false
}

// parseBytes parses sizes such as 5kB, 1.5GB or 2MiB; SI units are powers
// of 1000, the "i" forms powers of 1024.
func parseBytes(s string) (uint64, error) {
	end := 0
	for end < len(s) && (isDigit(rune(s[end])) || s[end] == '.') {
		end++
	}
	num := s[:end]
	f, err := strconv.ParseFloat(num, 64)
	if err != nil {
		return 0, err
	}
	mult, ok := byteUnit(strings.ToLower(strings.TrimSpace(s[end:])))
	if !ok {
		return 0, fmt.Errorf("unhandled size name: %q", s[end:])
	}
	if !strings.Contains(num, ".") {
		if v, perr := strconv.ParseUint(num, 10, 64); perr == nil {
			hi, lo := bits.Mul64(v, mult)
			if hi != 0 {
				return 0, fmt.Errorf("too large: %v", s)
			}
			return lo, nil
		}
	}
	f *= float64(mult)
	if f >= math.MaxUint64 {
		return 0, fmt.Errorf("too large: %v", s)
	}
	return uint64(f), nil
}

// formatRangeDuration renders a range or step the way Prometheus does:
// years and weeks only when exact, then days down to milliseconds.
func formatRangeDuration(d time.Duration) string {
	ms := d.Milliseconds()
	if ms == 0 {
		return "0s"
	}
	sign := ""
	if ms < 0 {
		sign, ms = "-", -ms
	}
	var sb strings.Builder
	part := func(unit string, mult int64, exact bool) {
		if exact && ms%mult != 0 {
			return
		}
		if v := ms / mult; v > 0 {
			fmt.Fprintf(&sb, "%d%s", v, unit)
			ms -= v * mult
		}
	}
	part("y", 1000*60*60*24*365, true)
	part("w", 1000*60*60*24*7, true)
	part("d", 1000*60*60*24, false)
	part("h", 1000*60*60, false)
	part("m", 1000*60, false)
	part("s", 1000, false)
	part("ms", 1, false)
	return sign + sb.String()
}
