// Package parity checks grayloki's own LogQL parser (internal/logql) against
// Loki's parser, github.com/grafana/loki/v3/pkg/logql/syntax v3.7.11, which is
// AGPL-3.0 and therefore only ever linked into this test module.
//
// Every line of testdata/corpus.txt must behave the same in both parsers: both
// accept it with equal canonical strings (after the normalisation below), or
// both reject it. Lines where the parsers are known to differ live in
// testdata/divergences.txt; each must still differ and must be explained in
// README.md, so a divergence can neither hide nor go stale.
//
// Normalisation, applied to both canonical strings outside quoted strings:
//   - backtick strings are rewritten as double-quoted Go strings, because Loki
//     prints some regular expressions of label filters in backticks;
//   - vector(x) is rewritten with the shortest decimal form of x, because Loki
//     prints it with six decimals;
//   - byte sizes in label filters are rewritten as exact byte counts, because
//     Loki prints them rounded (1.5GB) and grayloki prints exact counts.
package parity

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/grafana/loki/v3/pkg/logql/syntax"

	"grayloki/internal/logql"
)

func readLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

var (
	vectorRE = regexp.MustCompile(`vector\(([^)]*)\)`)
	bytesRE  = regexp.MustCompile(`([<>=])(\d+(?:\.\d+)?)(B|kB|MB|GB|TB|PB|EB)`)
)

var siUnits = map[string]float64{"B": 1, "kB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12, "PB": 1e15, "EB": 1e18}

// normalize rewrites the places where the two canonical forms differ on
// purpose, leaving quoted strings untouched.
func normalize(s string) string {
	var sb strings.Builder
	for len(s) > 0 {
		i := strings.IndexAny(s, "\"`")
		if i < 0 {
			sb.WriteString(normalizeCode(s))
			break
		}
		sb.WriteString(normalizeCode(s[:i]))
		lit, rest := splitLiteral(s[i:])
		if lit[0] == '`' {
			lit = strconv.Quote(lit[1 : len(lit)-1])
		}
		sb.WriteString(lit)
		s = rest
	}
	return sb.String()
}

// splitLiteral cuts the quoted string at the start of s from the rest.
func splitLiteral(s string) (lit, rest string) {
	q := s[0]
	for i := 1; i < len(s); i++ {
		switch {
		case q == '"' && s[i] == '\\':
			i++
		case s[i] == q:
			return s[:i+1], s[i+1:]
		}
	}
	return s, ""
}

func normalizeCode(s string) string {
	s = vectorRE.ReplaceAllStringFunc(s, func(m string) string {
		v, err := strconv.ParseFloat(vectorRE.FindStringSubmatch(m)[1], 64)
		if err != nil {
			return m
		}
		return "vector(" + strconv.FormatFloat(v, 'f', -1, 64) + ")"
	})
	return bytesRE.ReplaceAllStringFunc(s, func(m string) string {
		parts := bytesRE.FindStringSubmatch(m)
		v, err := strconv.ParseFloat(parts[2], 64)
		if err != nil {
			return m
		}
		return fmt.Sprintf("%s%.0fB", parts[1], v*siUnits[parts[3]])
	})
}

// outcome parses q with both parsers and returns what each said.
func outcome(q string) (lokiOK, mineOK bool, lokiOut, mineOut string) {
	le, lerr := syntax.ParseExpr(q)
	me, merr := logql.ParseExpr(q)
	if lerr == nil {
		lokiOK, lokiOut = true, normalize(le.String())
	}
	if merr == nil {
		mineOK, mineOut = true, normalize(me.String())
	}
	return lokiOK, mineOK, lokiOut, mineOut
}

func TestCorpus(t *testing.T) {
	lines := readLines(t, "testdata/corpus.txt")
	valid, invalid := 0, 0
	for _, q := range lines {
		lokiOK, mineOK, lokiOut, mineOut := outcome(q)
		if lokiOK {
			valid++
		} else {
			invalid++
		}
		switch {
		case lokiOK != mineOK:
			t.Errorf("accept mismatch for %q: loki=%v grayloki=%v", q, lokiOK, mineOK)
		case lokiOK && lokiOut != mineOut:
			t.Errorf("canonical string mismatch for %q:\n loki:     %s\n grayloki: %s", q, lokiOut, mineOut)
		}
	}
	if valid < 80 || invalid < 20 {
		t.Errorf("corpus too small: %d accepted and %d rejected by loki, want at least 80 and 20", valid, invalid)
	}
}

func TestDivergences(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range readLines(t, "testdata/divergences.txt") {
		lokiOK, mineOK, lokiOut, mineOut := outcome(q)
		if lokiOK == mineOK && lokiOut == mineOut {
			t.Errorf("%q no longer diverges: remove it from divergences.txt and README.md", q)
		}
		if !strings.Contains(string(readme), "`"+q+"`") {
			t.Errorf("%q is not explained in README.md", q)
		}
	}
}

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"{a=`b`} | foo=~`x\\y`":           "{a=\"b\"} | foo=~\"x\\\\y\"",
		"vector(1.500000)":                "vector(1.5)",
		"{a=\"vector(1.0)\"}":             "{a=\"vector(1.0)\"}",
		"| foo>=1.5GB | bar<10B":          "| foo>=1500000000B | bar<10B",
		"| foo>1.0kB":                     "| foo>1000B",
		"{a=\"x>1kB\"} | foo>1.0kB":       "{a=\"x>1kB\"} | foo>1000B",
		"{a=\"say \\\"hi\\\"\"} |= \"b\"": "{a=\"say \\\"hi\\\"\"} |= \"b\"",
	}
	for in, want := range cases {
		if got := normalize(in); got != want {
			t.Errorf("normalize(%s) = %s, want %s", in, got, want)
		}
	}
}
