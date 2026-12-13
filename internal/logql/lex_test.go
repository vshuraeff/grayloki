package logql

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

type lexed struct {
	kind tokKind
	text string
}

func lexAll(src string) []lexed {
	l := newLexer(src)
	var out []lexed
	for {
		t := l.next()
		if t.kind == tokEOF {
			return out
		}
		out = append(out, lexed{t.kind, t.text})
		if t.kind == tokError {
			return out
		}
	}
}

func TestLexTokens(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []lexed
	}{
		{"selector", `{a="b"}`, []lexed{{tokOp, "{"}, {tokIdent, "a"}, {tokOp, "="}, {tokString, "b"}, {tokOp, "}"}}},
		{"operators", "|= != |~ !~ |> !> =~ == >= <= < >", []lexed{
			{tokOp, "|="}, {tokOp, "!="}, {tokOp, "|~"}, {tokOp, "!~"}, {tokOp, "|>"}, {tokOp, "!>"},
			{tokOp, "=~"}, {tokOp, "=="}, {tokOp, ">="}, {tokOp, "<="}, {tokOp, "<"}, {tokOp, ">"},
		}},
		{"arithmetic", "+ - * / % ^", []lexed{{tokOp, "+"}, {tokOp, "-"}, {tokOp, "*"}, {tokOp, "/"}, {tokOp, "%"}, {tokOp, "^"}}},
		{"raw string", "`a\\nb`", []lexed{{tokString, `a\nb`}}},
		{"escaped string", `"a\"b\n"`, []lexed{{tokString, "a\"b\n"}}},
		{"comment", "a # b c\nd", []lexed{{tokIdent, "a"}, {tokIdent, "d"}}},
		{"unicode ident", "ä_1", []lexed{{tokIdent, "ä_1"}}},
		{"keyword case", "JSON By", []lexed{{tokKeyword, "json"}, {tokKeyword, "by"}}},
		{"function keyword", "rate(", []lexed{{tokKeyword, "rate"}, {tokOp, "("}}},
		{"function keyword spaced", "rate  (", []lexed{{tokKeyword, "rate"}, {tokOp, "("}}},
		{"function keyword before by", "sum by (", []lexed{{tokKeyword, "sum"}, {tokKeyword, "by"}, {tokOp, "("}}},
		{"function word as label", "rate =", []lexed{{tokIdent, "rate"}, {tokOp, "="}}},
		{"function word before by without paren", "rate by x", []lexed{{tokIdent, "rate"}, {tokKeyword, "by"}, {tokIdent, "x"}}},
		{"plain keyword is never a label", "or", []lexed{{tokKeyword, "or"}}},
		{"ip is a function word", "ip =", []lexed{{tokIdent, "ip"}, {tokOp, "="}}},
		{"number", "12 1.5 .5 5. 1e3 1E-2", []lexed{
			{tokNumber, "12"}, {tokNumber, "1.5"}, {tokNumber, ".5"}, {tokNumber, "5."}, {tokNumber, "1e3"}, {tokNumber, "1E-2"},
		}},
		{"number then dot dot", "1.2.3", []lexed{{tokNumber, "1.2"}, {tokNumber, ".3"}}},
		{"duration", "5m 1h30m 1.5s 500ms 2d", []lexed{
			{tokDuration, "5m"}, {tokDuration, "1h30m"}, {tokDuration, "1.5s"}, {tokDuration, "500ms"}, {tokDuration, "2d"},
		}},
		{"negative duration", "-5s", []lexed{{tokDuration, "-5s"}}},
		{"minus number", "- 5 -5", []lexed{{tokOp, "-"}, {tokNumber, "5"}, {tokOp, "-"}, {tokNumber, "5"}}},
		{"bytes", "5kB 1.5GB 2MiB 5k", []lexed{{tokBytes, "5kB"}, {tokBytes, "1.5GB"}, {tokBytes, "2MiB"}, {tokBytes, "5k"}}},
		{"number then word", "5 m", []lexed{{tokNumber, "5"}, {tokIdent, "m"}}},
		{"not a unit", "5ab", []lexed{{tokNumber, "5"}, {tokIdent, "ab"}}},
		{"range", "[5m]", []lexed{{tokRange, "5m"}}},
		{"flags", "--strict --keep-empty", []lexed{{tokFlag, "--strict"}, {tokFlag, "--keep-empty"}}},
		{"unknown flag", "--foo", []lexed{{tokOp, "-"}, {tokOp, "-"}, {tokIdent, "foo"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := lexAll(tt.src); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("lex(%q)\n got %v\nwant %v", tt.src, got, tt.want)
			}
		})
	}
}

func TestLexValues(t *testing.T) {
	d := newLexer("1h30m").next()
	if d.kind != tokDuration || d.dur != 90*time.Minute {
		t.Errorf("duration token = %+v", d)
	}
	n := newLexer("-1h").next()
	if n.dur != -time.Hour {
		t.Errorf("negative duration = %v", n.dur)
	}
	b := newLexer("1.5GB").next()
	if b.kind != tokBytes || b.size != 1_500_000_000 {
		t.Errorf("bytes token = %+v", b)
	}
	r := newLexer("[1d]").next()
	if r.kind != tokRange || r.dur != 24*time.Hour {
		t.Errorf("range token = %+v", r)
	}
}

func TestLexErrors(t *testing.T) {
	tests := []struct {
		src       string
		line, col int
		msg       string
	}{
		{`"abc`, 1, 1, "literal not terminated"},
		{"\"a\nb\"", 1, 1, "literal not terminated"},
		{"`abc", 1, 1, "literal not terminated"},
		{`"a\qb"`, 1, 1, "invalid string literal"},
		{"\"\xff\"", 1, 1, "invalid UTF-8"},
		{"[5m", 1, 1, "missing closing ']'"},
		{"[5]", 1, 1, "not a valid duration"},
		{"[1.5s]", 1, 1, "unknown unit"},
		{"[1m1h]", 1, 1, "not a valid duration"},
		{"\n  [x]", 2, 3, "not a valid duration"},
		{"1e", 1, 1, "exponent has no digits"},
		{"0x10", 1, 1, "base-prefixed"},
		{"0b1", 1, 1, "base-prefixed"},
		{"0B", 1, 1, "base-prefixed"},
		{"08", 1, 1, "octal"},
		{"5PB", 1, 1, "'p' exponent"},
		{"0p", 1, 1, "'p' exponent"},
		{"!", 1, 1, "unexpected character"},
		{"~", 1, 1, "unexpected character"},
		{"'a'", 1, 1, "unexpected character"},
		{"@", 1, 1, "unexpected character"},
	}
	for _, tt := range tests {
		toks := lexAll(tt.src)
		last := toks[len(toks)-1]
		if last.kind != tokError {
			t.Errorf("lex(%q) = %v, want an error", tt.src, toks)
			continue
		}
		_, err := ParseExpr(tt.src)
		pe, ok := err.(*ParseError)
		if !ok {
			t.Errorf("ParseExpr(%q) error = %v, want *ParseError", tt.src, err)
			continue
		}
		if pe.Line != tt.line || pe.Col != tt.col || !strings.Contains(pe.Msg, tt.msg) {
			t.Errorf("ParseExpr(%q) = line %d col %d %q, want line %d col %d containing %q", tt.src, pe.Line, pe.Col, pe.Msg, tt.line, tt.col, tt.msg)
		}
	}
}
