package logql

import (
	"fmt"
	"math"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestParseCanonical(t *testing.T) {
	tests := []struct{ name, in, want string }{
		// selectors
		{"selector", `{a="b"}`, `{a="b"}`},
		{"raw string and spaces", "{ service_name=`db` } ", `{service_name="db"}`},
		{"all matcher types", `{a="b",c!="d",e=~"f",g!~"h"}`, `{a="b", c!="d", e=~"f", g!~"h"}`},
		{"empty compatible beside selective", `{a=~".*", b="c"}`, `{a=~".*", b="c"}`},
		{"negative regexp matching everything", `{a!~".*"}`, `{a!~".*"}`},
		{"value escapes", `{a="b\n\"c"}`, `{a="b\n\"c"}`},
		{"keyword like label names", `{rate="1", sum="2", duration="3", bytes="4", ip="5"}`, `{rate="1", sum="2", duration="3", bytes="4", ip="5"}`},
		{"parenthesised", `(({a="b"}))`, `{a="b"}`},
		{"comment", "{a=\"b\"} # note", `{a="b"}`},
		// line filters
		{"line filters", `{a="b"} |= "x" != "y" |~ "z" !~ "w"`, `{a="b"} |= "x" != "y" |~ "z" !~ "w"`},
		{"raw line filter", "{a=\"b\"} |= `a\"b`", `{a="b"} |= "a\"b"`},
		{"or chain", `{a="b"} |= "x" or "y" or "z"`, `{a="b"} |= "x" or "y" or "z"`},
		{"regexp or chain", `{a="b"} |~ "x" or "y"`, `{a="b"} |~ "x" or "y"`},
		{"negative or chain splits", `{a="b"} != "x" or "y" or "z"`, `{a="b"} != "x" != "y" != "z"`},
		{"negative regexp or chain splits", `{a="b"} !~ "x" or "y"`, `{a="b"} !~ "x" !~ "y"`},
		{"mixed chains", `{a="b"} |= "x" or "y" != "z" or "w"`, `{a="b"} |= "x" or "y" != "z" != "w"`},
		{"unvalidated line regexp", `{a="b"} |~ "("`, `{a="b"} |~ "("`},
		{"no spaces", `{a="b"}|="x"|~"y"`, `{a="b"} |= "x" |~ "y"`},
		// parsers and formatters
		{"json", `{a="b"} | json`, `{a="b"} | json`},
		{"json params", `{a="b"} | json a, b="c.d[0]"`, `{a="b"} | json a="a",b="c.d[0]"`},
		{"logfmt", `{a="b"} | logfmt`, `{a="b"} | logfmt`},
		{"logfmt flags and params", `{a="b"} | logfmt --keep-empty --strict x, y="z"`, `{a="b"} | logfmt --strict --keep-empty x="x",y="z"`},
		{"drop", `{a="b"} | drop x, y="z", w=~"v", u!="t", s!~"r"`, `{a="b"} | drop x,y="z",w=~"v",u!="t",s!~"r"`},
		{"keep", `{a="b"} | keep x, y="z"`, `{a="b"} | keep x,y="z"`},
		{"line_format", "{a=\"b\"} | line_format `{{ .x | upper }}`", `{a="b"} | line_format "{{ .x | upper }}"`},
		{"label_format", `{a="b"} | label_format x=y, z="{{.w}}"`, `{a="b"} | label_format x=y,z="{{.w}}"`},
		{"stage order", `{a="b"} |= "x" | json | foo="1" |= "y"`, `{a="b"} |= "x" | json | foo="1" |= "y"`},
		// label filters
		{"string filters", `{a="b"} | x="1" | y!="2" | z=~"3.*" | w!~"4"`, `{a="b"} | x="1" | y!="2" | z=~"3.*" | w!~"4"`},
		{"single equals", `{a="b"} | x = "1"`, `{a="b"} | x="1"`},
		{"numeric filters", `{a="b"} | x > 5 | y >= -1.5 | z < +2 | w <= 1e3 | v == 4 | u = 4 | t != 0`, `{a="b"} | x>5 | y>=-1.5 | z<2 | w<=1000 | v==4 | u==4 | t!=0`},
		{"duration filters", `{a="b"} | x > 5s | y >= 1h30m | z < 500ms | w == 1d | v != 1.5h | u >= -5s`, `{a="b"} | x>5s | y>=1h30m0s | z<500ms | w==24h0m0s | v!=1h30m0s | u>=-5s`},
		{"bytes filters", `{a="b"} | x > 5kB | y >= 1.5GB | z < 10B | w == 2KiB | v != 5k`, `{a="b"} | x>5000B | y>=1500000000B | z<10B | w==2048B | v!=5000B`},
		{"and comma juxtaposition", `{a="b"} | x="1" and y="2", z="3" w="4"`, `{a="b"} | ( x="1" , ( y="2" , ( z="3" , w="4" ) ) )`},
		{"or loosest", `{a="b"} | x="1" or y="2" and z="3"`, `{a="b"} | ( x="1" or ( y="2" , z="3" ) )`},
		{"and then or", `{a="b"} | x="1" and y="2" or z="3"`, `{a="b"} | ( ( x="1" , y="2" ) or z="3" )`},
		{"comma swallows or", `{a="b"} | x="1", y="2" or z="3"`, `{a="b"} | ( x="1" , ( y="2" or z="3" ) )`},
		{"or chain left assoc", `{a="b"} | x="1" or y="2" or z="3"`, `{a="b"} | ( ( x="1" or y="2" ) or z="3" )`},
		{"and chain left assoc", `{a="b"} | x="1" and y="2" and z="3"`, `{a="b"} | ( ( x="1" , y="2" ) , z="3" )`},
		{"parenthesised filters", `{a="b"} | (x="1" or y="2") z="3"`, `{a="b"} | ( ( x="1" or y="2" ) , z="3" )`},
		{"redundant parentheses", `{a="b"} | ((x="1"))`, `{a="b"} | x="1"`},
		// range aggregations
		{"count_over_time", `count_over_time({a="b"}[5m])`, `count_over_time({a="b"}[5m])`},
		{"rate with offset", `rate({a="b"}[5m] offset 1h)`, `rate({a="b"}[5m] offset 1h0m0s)`},
		{"negative offset", `rate({a="b"}[5m] offset -1h)`, `rate({a="b"}[5m] offset -1h0m0s)`},
		{"zero offset dropped", `rate({a="b"}[5m] offset 0s)`, `rate({a="b"}[5m])`},
		{"bytes functions", `bytes_over_time({a="b"}[1m]) `, `bytes_over_time({a="b"}[1m])`},
		{"bytes_rate", `bytes_rate({a="b"}[1m])`, `bytes_rate({a="b"}[1m])`},
		{"absent_over_time", `absent_over_time({a="b"} | json [1m])`, `absent_over_time({a="b"} | json[1m])`},
		{"range formats", `count_over_time({a="b"}[90s]) + count_over_time({a="b"}[7d]) + count_over_time({a="b"}[1w1d]) + count_over_time({a="b"}[0])`,
			`(((count_over_time({a="b"}[1m30s]) + count_over_time({a="b"}[1w])) + count_over_time({a="b"}[8d])) + count_over_time({a="b"}[0s]))`},
		{"range year", `count_over_time({a="b"}[1y])`, `count_over_time({a="b"}[1y])`},
		{"pipeline in range", `count_over_time({a="b"} |= "x" | json | y > 1 [5m])`, `count_over_time({a="b"} |= "x" | json | y>1[5m])`},
		{"parenthesised selector", `count_over_time(({a="b"} | json)[5m] offset 1m)`, `count_over_time({a="b"} | json[5m] offset 1m0s)`},
		{"parenthesised range", `count_over_time(({a="b"}[5m]))`, `count_over_time({a="b"}[5m])`},
		{"stages after range", `count_over_time({a="b"} [5m] offset 1m |= "x" | json)`, `count_over_time({a="b"} |= "x" | json[5m] offset 1m0s)`},
		{"keyword case", `COUNT_OVER_TIME({a="b"}[5m])`, `count_over_time({a="b"}[5m])`},
		// unwrap
		{"unwrap", `sum_over_time({a="b"} | unwrap x [5m])`, `sum_over_time({a="b"} | unwrap x[5m])`},
		{"unwrap conversions", `min_over_time({a="b"} | unwrap bytes(x) [5m]) + min_over_time({a="b"} | unwrap duration(x) [5m]) + min_over_time({a="b"} | unwrap duration_seconds(x) [5m])`,
			`((min_over_time({a="b"} | unwrap bytes(x)[5m]) + min_over_time({a="b"} | unwrap duration(x)[5m])) + min_over_time({a="b"} | unwrap duration_seconds(x)[5m]))`},
		{"unwrap with post filters", `max_over_time({a="b"} | json | unwrap x | y > 1 | z="q" [5m])`, `max_over_time({a="b"} | json | unwrap x | y>1 | z="q"[5m])`},
		{"unwrap after range", `max_over_time({a="b"} [5m] offset 5m | json | unwrap x)`, `max_over_time({a="b"} | json | unwrap x[5m] offset 5m0s)`},
		{"unwrap after parenthesised selector", `rate(({a="b"})[5m] | unwrap x)`, `rate({a="b"} | unwrap x[5m])`},
		{"unwrap with rate", `rate({a="b"} | unwrap x [5m])`, `rate({a="b"} | unwrap x[5m])`},
		{"avg grouping", `avg_over_time({a="b"} | unwrap x [5m]) by (y, z)`, `avg_over_time({a="b"} | unwrap x[5m]) by (y,z)`},
		{"min without", `min_over_time({a="b"} | unwrap x [5m]) without (y)`, `min_over_time({a="b"} | unwrap x[5m]) without (y)`},
		{"max empty grouping kept", `max_over_time({a="b"} | unwrap x [5m]) by ()`, `max_over_time({a="b"} | unwrap x[5m]) by ()`},
		// vector aggregations
		{"sum", `sum(rate({a="b"}[5m]))`, `sum(rate({a="b"}[5m]))`},
		{"grouping before", `sum by (x, y) (rate({a="b"}[5m]))`, `sum by (x,y)(rate({a="b"}[5m]))`},
		{"grouping after", `sum(rate({a="b"}[5m])) without (x)`, `sum without (x)(rate({a="b"}[5m]))`},
		{"empty by kept", `sum by () (rate({a="b"}[5m]))`, `sum by ()(rate({a="b"}[5m]))`},
		{"empty without kept", `sum without () (rate({a="b"}[5m]))`, `sum without ()(rate({a="b"}[5m]))`},
		{"all operators", `count(rate({a="b"}[5m])) + avg(rate({a="b"}[5m])) + min(rate({a="b"}[5m])) + max(rate({a="b"}[5m]))`,
			`(((count(rate({a="b"}[5m])) + avg(rate({a="b"}[5m]))) + min(rate({a="b"}[5m]))) + max(rate({a="b"}[5m])))`},
		{"topk", `topk(3, rate({a="b"}[5m]))`, `topk(3,rate({a="b"}[5m]))`},
		{"topk grouping after", `topk(3, rate({a="b"}[5m])) by (x)`, `topk by (x)(3,rate({a="b"}[5m]))`},
		{"bottomk grouping before", `bottomk by (x) (3, rate({a="b"}[5m]))`, `bottomk by (x)(3,rate({a="b"}[5m]))`},
		{"nested", `topk(3, sum by (a) (rate({a="b"}[5m])))`, `topk(3,sum by (a)(rate({a="b"}[5m])))`},
		{"literal argument", `sum(1)`, `sum(1)`},
		{"label named like function", `sum by (rate, count) (rate({a="b"}[5m]))`, `sum by (rate,count)(rate({a="b"}[5m]))`},
		{"drilldown query", `sum by (level, detected_level) (count_over_time({service_name="web"} | drop __error__[1m]))`, `sum by (level,detected_level)(count_over_time({service_name="web"} | drop __error__[1m]))`},
		// binary operations and literals
		{"literal", `5`, `5`},
		{"signed literal", `- 1.5`, `-1.5`},
		{"plus literal", `+1`, `1`},
		{"literal folding precedence", `1 + 2 * 3`, `7`},
		{"literal power right assoc", `2 ^ 3 ^ 2`, `512`},
		{"literal parentheses", `(1+2)*3`, `9`},
		{"literal comparison", `1 > 2`, `0`},
		{"literal comparison true", `2 >= 1`, `1`},
		{"literal division by zero", `1 / 0`, `NaN`},
		{"literal modulo", `8 % 3`, `2`},
		{"vector", `vector(1.5)`, `vector(1.5)`},
		{"vector sum", `vector(1)+vector(1)`, `(vector(1) + vector(1))`},
		{"vector scalar", `vector(1) + 2`, `(vector(1) + 2)`},
		{"scalar vector", `2 > bool vector(1)`, `(2 > bool vector(1))`},
		{"comparison", `rate({a="b"}[5m]) > 10`, `(rate({a="b"}[5m]) > 10)`},
		{"comparison bool", `rate({a="b"}[5m]) == bool 10`, `(rate({a="b"}[5m]) == bool 10)`},
		{"arithmetic bool", `rate({a="b"}[5m]) + bool 1`, `(rate({a="b"}[5m]) + bool 1)`},
		{"set operators", `rate({a="b"}[5m]) or rate({c="d"}[5m]) unless rate({e="f"}[5m])`, `(rate({a="b"}[5m]) or (rate({c="d"}[5m]) unless rate({e="f"}[5m])))`},
		{"and", `rate({a="b"}[5m]) and rate({c="d"}[5m])`, `(rate({a="b"}[5m]) and rate({c="d"}[5m]))`},
		{"precedence", `rate({a="b"}[5m]) + 1 * 2 > 3 and rate({c="d"}[5m])`, `(((rate({a="b"}[5m]) + 2) > 3) and rate({c="d"}[5m]))`},
		{"left associative", `rate({a="b"}[5m]) - 1 - 2`, `((rate({a="b"}[5m]) - 1) - 2)`},
		{"power right associative", `rate({a="b"}[5m]) ^ 2 ^ 3`, `(rate({a="b"}[5m]) ^ 8)`},
		{"unary binds a literal only", `rate({a="b"}[5m]) * -2`, `(rate({a="b"}[5m]) * -2)`},
		{"parenthesised metric", `(rate({a="b"}[5m]) + 1) * 2`, `((rate({a="b"}[5m]) + 1) * 2)`},
		{"division of aggregations", `sum(count_over_time({a="b"}[1m])) / sum(count_over_time({a="b"}[1m]))`, `(sum(count_over_time({a="b"}[1m])) / sum(count_over_time({a="b"}[1m])))`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := ParseExpr(tt.in)
			if err != nil {
				t.Fatalf("ParseExpr(%q): %v", tt.in, err)
			}
			if got := e.String(); got != tt.want {
				t.Errorf("ParseExpr(%q).String()\n got %s\nwant %s", tt.in, got, tt.want)
			}
			// canonical output parses back to itself
			if strings.Contains(tt.want, "NaN") {
				return
			}
			again, err := ParseExpr(tt.want)
			if err != nil {
				t.Fatalf("reparse %q: %v", tt.want, err)
			}
			if again.String() != tt.want {
				t.Errorf("reparse %q renders %q", tt.want, again.String())
			}
		})
	}
}

func TestParseTree(t *testing.T) {
	t.Run("log selector", func(t *testing.T) {
		e := mustParse(t, `{a="b", c=~"d"} |= "x" or "y" | json | foo > 5 | drop z`)
		want := &LogSelectorExpr{
			Matchers: []Matcher{{MatchEqual, "a", "b"}, {MatchRegexp, "c", "d"}},
			Pipeline: []Stage{
				&LineFilterStage{Op: LineContains, Values: []string{"x", "y"}},
				&JSONStage{},
				&LabelFilterStage{Filter: NumericLabelFilter{Name: "foo", Op: CmpGreater, Value: 5}},
				&DropStage{Items: []NamedMatcher{{Name: "z"}}},
			},
		}
		if !reflect.DeepEqual(e, want) {
			t.Errorf("got %#v\nwant %#v", e, want)
		}
	})
	t.Run("range aggregation", func(t *testing.T) {
		e := mustParse(t, `avg_over_time({a="b"} | unwrap bytes(x) | y > 1KB [5m] offset 1h) by (z)`)
		want := &RangeAggregationExpr{
			Op: RangeAvgOverTime,
			Left: &LogSelectorExpr{
				Matchers: []Matcher{{MatchEqual, "a", "b"}},
				Pipeline: []Stage{
					&UnwrapStage{Label: "x", Conv: UnwrapBytes},
					&LabelFilterStage{Filter: BytesLabelFilter{Name: "y", Op: CmpGreater, Value: 1000}},
				},
			},
			Range:    5 * time.Minute,
			Offset:   time.Hour,
			Grouping: &Grouping{Labels: []string{"z"}},
		}
		if !reflect.DeepEqual(e, want) {
			t.Errorf("got %#v\nwant %#v", e, want)
		}
		if u := e.(*RangeAggregationExpr).Left.Unwrap(); u == nil || u.Label != "x" {
			t.Errorf("Unwrap() = %v", u)
		}
	})
	t.Run("vector aggregation", func(t *testing.T) {
		e := mustParse(t, `topk by (x) (3, rate({a="b"}[1m]))`)
		agg := e.(*VectorAggregationExpr)
		if agg.Op != VectorTopK || agg.Param != 3 || !reflect.DeepEqual(agg.Grouping, &Grouping{Labels: []string{"x"}}) {
			t.Errorf("got %#v", agg)
		}
		if _, ok := agg.Left.(*RangeAggregationExpr); !ok {
			t.Errorf("Left = %T", agg.Left)
		}
	})
	t.Run("binary operation", func(t *testing.T) {
		e := mustParse(t, `rate({a="b"}[1m]) > bool 1 + 2`)
		bin := e.(*BinOpExpr)
		if bin.Op != OpGt || !bin.ReturnBool {
			t.Errorf("got %#v", bin)
		}
		if lit, ok := bin.Right.(*LiteralExpr); !ok || lit.Value != 3 {
			t.Errorf("Right = %#v, want the folded literal 3", bin.Right)
		}
	})
	t.Run("literals", func(t *testing.T) {
		if lit := mustParse(t, "1/0").(*LiteralExpr); !math.IsNaN(lit.Value) {
			t.Errorf("1/0 = %v, want NaN", lit.Value)
		}
		if v := mustParse(t, "vector(2)").(*VectorExpr); v.Value != 2 {
			t.Errorf("vector(2) = %v", v)
		}
	})
	t.Run("matchers", func(t *testing.T) {
		tests := []struct {
			m    Matcher
			want bool
		}{
			{Matcher{MatchEqual, "a", ""}, true},
			{Matcher{MatchEqual, "a", "b"}, false},
			{Matcher{MatchNotEqual, "a", "b"}, true},
			{Matcher{MatchNotEqual, "a", ""}, false},
			{Matcher{MatchRegexp, "a", ".*"}, true},
			{Matcher{MatchRegexp, "a", ".+"}, false},
			{Matcher{MatchNotRegexp, "a", ".*"}, false},
			{Matcher{MatchNotRegexp, "a", ".+"}, true},
		}
		for _, tt := range tests {
			if got := tt.m.MatchesEmpty(); got != tt.want {
				t.Errorf("%s MatchesEmpty() = %v, want %v", tt.m, got, tt.want)
			}
		}
	})
}

func TestMatcherString(t *testing.T) {
	tests := []struct {
		m    Matcher
		want string
	}{
		{Matcher{MatchEqual, "a_1", "b"}, `a_1="b"`},
		{Matcher{MatchNotRegexp, "ä", "b"}, `"ä"!~"b"`},
		{Matcher{MatchRegexp, "1a", "b"}, `"1a"=~"b"`},
		{Matcher{MatchEqual, "a", "x\ny"}, `a="x\ny"`},
	}
	for _, tt := range tests {
		if got := tt.m.String(); got != tt.want {
			t.Errorf("String() = %s, want %s", got, tt.want)
		}
	}
	if got := mustParse(t, `{ä="c"}`).String(); got != `{"ä"="c"}` {
		t.Errorf("unicode label renders %s", got)
	}
}

func TestRawStringKeepsCarriageReturn(t *testing.T) {
	e := mustParse(t, "{a=\"b\"} |= `x\r\ny`")
	f := e.(*LogSelectorExpr).Pipeline[0].(*LineFilterStage)
	if f.Values[0] != "x\r\ny" {
		t.Errorf("value = %q", f.Values[0])
	}
}

func TestRegexpMatcherValidation(t *testing.T) {
	_, err := ParseExpr(`{a=~"(b"}`)
	if err == nil || !strings.Contains(err.Error(), "(b") || strings.Contains(err.Error(), "^(?:") {
		t.Errorf("error = %v, want a message about the pattern as written", err)
	}
	// valid only because the anchoring group closes it
	if _, err := ParseExpr(`{a=~")*(", b="c"}`); err == nil {
		t.Error("unbalanced pattern accepted")
	}
}

func TestParseDeepNesting(t *testing.T) {
	const depth = 50000
	q := strings.Repeat("(", depth) + "1" + strings.Repeat(")", depth)
	if e := mustParse(t, q); e.String() != "1" {
		t.Errorf("got %s", e)
	}
}

// nonSpellable matches output that LogQL cannot read back: a quoted label
// name (non-ASCII names render quoted) or a non-finite number.
var nonSpellable = regexp.MustCompile(`NaN|Inf|"[^"\\]*[^\x00-\x7f][^"\\]*"[=!]`)

// checkRoundTrip reports whether the canonical text of an accepted query
// parses back to an equal tree.
func checkRoundTrip(q string) error {
	e, err := ParseExpr(q)
	if err != nil {
		return nil
	}
	s := e.String()
	if nonSpellable.MatchString(s) {
		return nil
	}
	again, err := ParseExpr(s)
	if err != nil {
		return fmt.Errorf("%q renders %q, which does not parse: %v", q, s, err)
	}
	if !reflect.DeepEqual(e, again) {
		return fmt.Errorf("%q renders %q, which parses to %s with a different tree", q, s, again)
	}
	return nil
}

func TestRoundTripCorpus(t *testing.T) {
	data, err := os.ReadFile("../../parity/testdata/corpus.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := ParseExpr(line); err == nil {
			n++
		}
		if err := checkRoundTrip(line); err != nil {
			t.Error(err)
		}
	}
	if n < 80 {
		t.Errorf("only %d corpus lines parsed", n)
	}
}

func TestRoundTripNumbers(t *testing.T) {
	queries := []string{
		`-0.0`, `0 * -1 + vector(1)`, `{a="b"} | s > -0.0`, `{a="b"} | s == -0.0`,
		`{a="b"} | s >= .5B`, `{a="b"} | s >= 0.0B`, `{a="b"} | s >= 0.5B`, `{a="b"} | s < 0.4kB`,
		`{a="b"} | s > 18446744073709551615B`, `{a="b"} | s > 1B`,
		`1e-300 + vector(1)`, `1e300 + vector(1)`, `4.9e-324 + vector(1)`, `1.7976931348623157e308 + vector(1)`,
		`vector(1e-300)`, `vector(1e300)`, `vector(0)`, `vector(4.9e-324)`,
		`{a="b"} | s > 1e-300`, `{a="b"} | s > 1e300`, `{a="b"} | s > -1e300`, `{a="b"} | s > 4.9e-324`,
		`{a="b"} | s > 0s`, `{a="b"} | s > -1h`, `{a="b"} | s > 1ns`, `{a="b"} | s > 2562047h47m16.854775807s`,
		`rate({a="b"}[1h] offset -90m)`, `rate({a="b"}[1h] offset 500us)`, `1e21 + vector(1)`, `-1e21 + vector(1)`,
	}
	for _, q := range queries {
		if err := checkRoundTrip(q); err != nil {
			t.Error(err)
		}
		if _, err := ParseExpr(q); err != nil {
			t.Errorf("ParseExpr(%q): %v", q, err)
		}
	}
	if lit := mustParse(t, "-0.0").(*LiteralExpr); !math.Signbit(lit.Value) || lit.String() != "-0.0" {
		t.Errorf("-0.0 parsed as %v, renders %s", lit.Value, lit)
	}
	if got := mustParse(t, `{a="b"} | s >= .5B`).String(); got != `{a="b"} | s>=0.0B` {
		t.Errorf(".5B renders %s", got)
	}
}

func TestBasePrefixedNumbersRejected(t *testing.T) {
	for _, q := range []string{"0x10", "0b1", "0o7", "0B", `{a="b"} | s > 0x10`, `{a="b"} | s >= 0B`, "-0"} {
		if e, err := ParseExpr(q); err == nil {
			t.Errorf("ParseExpr(%q) = %s, want an error", q, e)
		}
	}
}

func FuzzParseExpr(f *testing.F) {
	for _, q := range []string{
		`{a="b"} |= "x" or "y" | json | foo > 5 and bar="1"`,
		`sum by (a) (rate({a="b"}[5m] offset 1h)) > bool 1 + vector(2)`,
		`avg_over_time(({a="b"} | unwrap bytes(x))[5m] | y > 1KB) by (z)`,
		`topk(3, count_over_time({a=~"x.*"} | logfmt --strict | drop q [1h]))`,
		`-0.0 + vector(1e-300)`,
		`{a="b"} | s >= .5B | t > -0.0 | u < 1e300 | v == 1h30m`,
		`sum by () (rate({a="b"}[5m] offset -1h)) > bool 2`,
	} {
		f.Add(q)
	}
	f.Fuzz(func(t *testing.T, q string) {
		if _, err := ParseExpr(q); err != nil {
			if _, ok := err.(*ParseError); !ok {
				t.Fatalf("error %T is not *ParseError", err)
			}
			return
		}
		if err := checkRoundTrip(q); err != nil {
			t.Fatal(err)
		}
	})
}

func mustParse(t *testing.T, q string) Expr {
	t.Helper()
	e, err := ParseExpr(q)
	if err != nil {
		t.Fatalf("ParseExpr(%q): %v", q, err)
	}
	return e
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		in        string
		line, col int
		msg       string
	}{
		{"", 1, 1, "unexpected end of input"},
		{"a", 1, 1, "unexpected identifier"},
		{"{}", 1, 1, "at least one regexp or equality matcher"},
		{`{a=""}`, 1, 1, "at least one regexp or equality matcher"},
		{`{a!="b"}`, 1, 1, "at least one regexp or equality matcher"},
		{`{a=~".*"}`, 1, 1, "at least one regexp or equality matcher"},
		{`{a=~"("}`, 1, 5, "error parsing regexp"},
		{`{a="b"`, 1, 7, "unexpected end of input, expecting } or ,"},
		{`{a="b",}`, 1, 8, "unexpected }"},
		{`{a="b" c="d"}`, 1, 8, "unexpected identifier"},
		{`{a}`, 1, 3, "expecting = or != or =~ or !~"},
		{`{json="x"}`, 1, 2, "unexpected json"},
		{"{a=\"b\"}\n  | foo = bar", 2, 11, "unexpected identifier"},
		{`{a="b"} |= `, 1, 12, "unexpected end of input, expecting string"},
		{`{a="b"} |= x`, 1, 12, "unexpected identifier"},
		{`{a="b"} | unwrap x`, 1, 11, "unexpected unwrap"},
		{`{a="b"} | foo > "x"`, 1, 17, "unexpected string"},
		{`{a="b"} | foo == "x"`, 1, 18, "unexpected string"},
		{`{a="b"} | foo=~5`, 1, 16, "unexpected number"},
		{`{a="b"} | foo=~"("`, 1, 16, "error parsing regexp"},
		{`{a="b"} | foo and bar`, 1, 15, "unexpected and"},
		{`{a="b"} | drop`, 1, 15, "unexpected end of input, expecting identifier"},
		{`{a="b"} | label_format a`, 1, 25, "expecting ="},
		{`{a="b"} | label_format a=1`, 1, 26, "expecting identifier or string"},
		{`{a="b"} | json a=b`, 1, 18, "unexpected identifier"},
		{`{a="b"} | logfmt --foo`, 1, 20, "unexpected identifier"},
		{`{a="b"} | line_format x`, 1, 23, "unexpected identifier"},
		{`{a="b"} | regexp "(?P<x>.*)"`, 1, 11, "unsupported parser stage regexp"},
		{`{a="b"} |> "<_>"`, 1, 9, "unsupported pattern line filter |>"},
		{`{a="b"} |= ip("1.1.1.1")`, 1, 12, "unsupported ip() filter"},
		{`rate({a="b"})`, 1, 13, "expecting range"},
		{`rate({a="b"}[5m]`, 1, 17, "unexpected end of input, expecting )"},
		{`rate({a="b"}[5m] offset 5)`, 1, 25, "unexpected number 5, expecting duration"},
		{`rate({a="b"}[5m] offset 1m offset 2m)`, 1, 28, "unexpected offset"},
		{`rate({a="b"}[1.5s])`, 1, 13, "unknown unit"},
		{`rate(5, {a="b"}[5m])`, 1, 6, "parameter 5 not supported for operation rate"},
		{`rate({a="b"}[5m]) by (x)`, 1, 1, "grouping not allowed for rate aggregation"},
		{`sum_over_time({a="b"}[5m])`, 1, 1, "invalid aggregation sum_over_time without unwrap"},
		{`count_over_time({a="b"} | unwrap x [5m])`, 1, 1, "invalid aggregation count_over_time with unwrap"},
		{`sum_over_time({a="b"} | unwrap x [5m]) by (y)`, 1, 1, "grouping not allowed for sum_over_time aggregation"},
		{`min_over_time({a="b"} | unwrap x | json [5m])`, 1, 36, "unexpected json"},
		{`min_over_time({a="b"} | unwrap x |= "y" [5m])`, 1, 34, "unexpected |="},
		{`quantile_over_time(0.9, {a="b"} | unwrap x [5m])`, 1, 1, "unsupported function quantile_over_time"},
		{`sum by (a)`, 1, 11, "expecting ("},
		{`sum by (a,) (rate({a="b"}[5m]))`, 1, 11, "expecting identifier"},
		{`sum(rate({a="b"}[5m])) by (a) by (b)`, 1, 31, "unexpected by"},
		{`sum by (a) (rate({a="b"}[5m])) by (b)`, 1, 32, "unexpected by"},
		{`sum({a="b"})`, 1, 5, "metric expression is required"},
		{`sum(2, rate({a="b"}[5m]))`, 1, 5, "unsupported parameter for operation sum(2,"},
		{`topk(rate({a="b"}[5m]))`, 1, 1, "parameter required for operation topk"},
		{`topk(0, rate({a="b"}[5m]))`, 1, 6, "must be greater than 0"},
		{`topk(1.5, rate({a="b"}[5m]))`, 1, 6, "invalid parameter topk(1.5,"},
		{`stddev(rate({a="b"}[5m]))`, 1, 1, "unsupported function stddev"},
		{`vector(-1)`, 1, 8, "unexpected -"},
		{`vector(a)`, 1, 8, "unexpected identifier"},
		{`vector(1)[5m]`, 1, 10, "unexpected range"},
		{`-rate({a="b"}[5m])`, 1, 2, "expecting number"},
		{`1 +`, 1, 4, "unexpected end of input"},
		{`rate({a="b"}[5m]) = 1`, 1, 19, "unexpected ="},
		{`rate({a="b"}[5m]) > bool`, 1, 25, "unexpected end of input"},
		{`rate({a="b"}[5m]) / on(a) rate({a="b"}[5m])`, 1, 21, "unsupported vector matching modifier on"},
		{`{a="b"} + 1`, 1, 9, "unexpected type for left leg"},
		{`1 + {a="b"}`, 1, 3, "unexpected type for right leg"},
		{`1 and 2`, 1, 3, "unexpected literal for left leg"},
		{`rate({a="b"}[5m]) or 1`, 1, 19, "unexpected literal for right leg"},
		{`({a="b"}) |= "x"`, 1, 11, "unexpected |="},
		{`rate({a="b"}[5m]))`, 1, 18, "unexpected )"},
		{"{a=\"b\"} |= \"x", 1, 12, "literal not terminated"},
		{strings.Repeat("(", 3) + `1`, 1, 5, "unexpected end of input, expecting )"},
		{strings.Repeat("a", maxInputSize), 1, 1, "input size too long"},
	}
	for _, tt := range tests {
		name := tt.in
		if len(name) > 60 {
			name = name[:60]
		}
		t.Run(name, func(t *testing.T) {
			e, err := ParseExpr(tt.in)
			if err == nil {
				t.Fatalf("ParseExpr accepted %q as %v", tt.in, e)
			}
			pe, ok := err.(*ParseError)
			if !ok {
				t.Fatalf("error %T is not *ParseError", err)
			}
			if pe.Line != tt.line || pe.Col != tt.col || !strings.Contains(pe.Msg, tt.msg) {
				t.Errorf("got line %d col %d %q\nwant line %d col %d containing %q", pe.Line, pe.Col, pe.Msg, tt.line, tt.col, tt.msg)
			}
			if wantErr := "parse error at line"; !strings.HasPrefix(pe.Error(), wantErr) {
				t.Errorf("Error() = %q", pe.Error())
			}
		})
	}
}

func TestParseErrorOffset(t *testing.T) {
	_, err := ParseExpr("{a=\"b\"}\n  | foo = bar")
	pe := err.(*ParseError)
	if pe.Offset != 18 || pe.Line != 2 {
		t.Errorf("offset %d line %d, want offset 18 line 2", pe.Offset, pe.Line)
	}
}
