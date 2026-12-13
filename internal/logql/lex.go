package logql

import (
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type tokKind int

const (
	tokEOF tokKind = iota
	tokError
	tokIdent
	tokKeyword
	tokString
	tokNumber
	tokDuration
	tokBytes
	tokRange
	tokFlag
	tokOp
)

type position struct {
	offset, line, col int
}

// token carries the text of identifiers, lower-cased keywords, operators,
// numbers, flags and unquoted strings; for tokError it carries the message.
type token struct {
	kind tokKind
	text string
	dur  time.Duration
	size uint64
	pos  position
}

func (t token) isOp(ops ...string) bool {
	if t.kind != tokOp {
		return false
	}
	for _, op := range ops {
		if t.text == op {
			return true
		}
	}
	return false
}

func (t token) isKeyword(words ...string) bool {
	if t.kind != tokKeyword {
		return false
	}
	for _, w := range words {
		if t.text == w {
			return true
		}
	}
	return false
}

func (t token) describe() string {
	switch t.kind {
	case tokEOF:
		return "end of input"
	case tokIdent:
		return "identifier " + strconv.Quote(t.text)
	case tokString:
		return "string"
	case tokNumber:
		return "number " + t.text
	case tokDuration:
		return "duration"
	case tokBytes:
		return "bytes size"
	case tokRange:
		return "range"
	default:
		return t.text
	}
}

// functionKeyword reports words that are keywords only when used as a
// function or aggregation, that is when followed by "(" or by/without "(".
func functionKeyword(w string) bool {
	switch w {
	case "rate", "rate_counter", "count_over_time", "bytes_rate", "bytes_over_time",
		"avg_over_time", "sum_over_time", "min_over_time", "max_over_time",
		"stdvar_over_time", "stddev_over_time", "quantile_over_time",
		"first_over_time", "last_over_time", "absent_over_time", "vector",
		"sum", "avg", "max", "min", "count", "stddev", "stdvar", "bottomk", "topk",
		"sort", "sort_desc", "approx_topk", "label_replace",
		"bytes", "duration", "duration_seconds", "ip":
		return true
	}
	return false
}

// plainKeyword reports words that are keywords wherever they appear, so
// they cannot be label names.
func plainKeyword(w string) bool {
	switch w {
	case "by", "without", "bool", "offset", "on", "ignoring", "group_left", "group_right",
		"or", "and", "unless", "json", "regexp", "logfmt", "unpack", "pattern",
		"line_format", "label_format", "unwrap",
		"decolorize", "drop", "keep", "variants", "of":
		return true
	}
	return false
}

type lexer struct {
	src       string
	off       int
	line, col int
}

func newLexer(src string) *lexer {
	return &lexer{src: src, line: 1, col: 1}
}

func (l *lexer) pos() position {
	return position{offset: l.off, line: l.line, col: l.col}
}

func (l *lexer) peek() rune {
	if l.off >= len(l.src) {
		return -1
	}
	r, _ := utf8.DecodeRuneInString(l.src[l.off:])
	return r
}

func (l *lexer) advance() rune {
	r, n := utf8.DecodeRuneInString(l.src[l.off:])
	l.off += n
	if r == '\n' {
		l.line++
		l.col = 1
	} else {
		l.col++
	}
	return r
}

func (l *lexer) skipSpace() {
	for l.off < len(l.src) {
		switch r := l.peek(); {
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			l.advance()
		case r == '#':
			for l.off < len(l.src) && l.peek() != '\n' {
				l.advance()
			}
		default:
			return
		}
	}
}

func (l *lexer) fail(pos position, msg string) token {
	return token{kind: tokError, text: msg, pos: pos}
}

func (l *lexer) next() token {
	l.skipSpace()
	start := l.pos()
	if l.off >= len(l.src) {
		return token{kind: tokEOF, pos: start}
	}
	r := l.peek()
	switch {
	case r == '_' || unicode.IsLetter(r):
		return l.scanWord(start)
	case isDigit(r):
		return l.scanNumber(start)
	case r == '.' && l.off+1 < len(l.src) && isDigit(rune(l.src[l.off+1])):
		return l.scanNumber(start)
	case r == '"':
		return l.scanString(start)
	case r == '`':
		return l.scanRawString(start)
	case r == '[':
		return l.scanRange(start)
	case r == '-':
		return l.scanDash(start)
	}
	return l.scanOperator(start, r)
}

func (l *lexer) scanWord(start position) token {
	from := l.off
	for l.off < len(l.src) {
		r := l.peek()
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			break
		}
		l.advance()
	}
	text := l.src[from:l.off]
	lower := strings.ToLower(text)
	if functionKeyword(lower) && isFunctionCall(l.src[l.off:]) {
		return token{kind: tokKeyword, text: lower, pos: start}
	}
	if plainKeyword(lower) {
		return token{kind: tokKeyword, text: lower, pos: start}
	}
	return token{kind: tokIdent, text: text, pos: start}
}

// isFunctionCall tells whether the text after a word starts an argument
// list: "(" or by/without followed by "(".
func isFunctionCall(rest string) bool {
	rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
	if strings.HasPrefix(rest, "(") {
		return true
	}
	lower := strings.ToLower(rest)
	for _, w := range []string{"by", "without"} {
		if strings.HasPrefix(lower, w) {
			return strings.HasPrefix(strings.TrimLeftFunc(rest[len(w):], unicode.IsSpace), "(")
		}
	}
	return false
}

func (l *lexer) scanNumber(start position) token {
	from := l.off
	for isDigit(l.peek()) {
		l.advance()
	}
	if l.peek() == '.' {
		l.advance()
		for isDigit(l.peek()) {
			l.advance()
		}
	}
	if r := l.peek(); r == 'e' || r == 'E' {
		l.advance()
		if r := l.peek(); r == '+' || r == '-' {
			l.advance()
		}
		if !isDigit(l.peek()) {
			return l.fail(start, "exponent has no digits")
		}
		for isDigit(l.peek()) {
			l.advance()
		}
	}
	if r := l.peek(); r == 'p' || r == 'P' {
		return l.fail(start, "'p' exponent requires hexadecimal mantissa")
	}
	text := l.src[from:l.off]
	if text == "0" && strings.ContainsRune("bBoOxX", l.peek()) {
		return l.fail(start, "base-prefixed numbers are not supported")
	}
	if isBadOctal(text) {
		return l.fail(start, "invalid digit in octal literal")
	}
	if tok, ok := l.unitSuffix(start, text); ok {
		return tok
	}
	return token{kind: tokNumber, text: text, pos: start}
}

// isBadOctal reports integer literals such as 08: a leading zero makes Go's
// scanner read an octal number, so digits 8 and 9 are invalid.
func isBadOctal(text string) bool {
	return len(text) > 1 && text[0] == '0' && strings.Trim(text, "0123456789") == "" && strings.ContainsAny(text, "89")
}

// unitSuffix tries to read a duration or a byte size that continues a
// number with no space in between, such as 5m, 1h30m or 1.5GB.
func (l *lexer) unitSuffix(start position, prefix string) (token, bool) {
	if tail := l.tail(isDurationRune); tail != "" {
		if d, err := parseDurationToken(prefix + tail); err == nil {
			l.skip(tail)
			return token{kind: tokDuration, dur: d, text: prefix + tail, pos: start}, true
		}
	}
	if tail := l.tail(isBytesRune); tail != "" {
		if n, err := parseBytes(prefix + tail); err == nil {
			l.skip(tail)
			return token{kind: tokBytes, size: n, text: prefix + tail, pos: start}, true
		}
	}
	return token{}, false
}

func (l *lexer) tail(unit func(rune) bool) string {
	end := l.off
	for end < len(l.src) {
		r, n := utf8.DecodeRuneInString(l.src[end:])
		if !isUnitTail(r, unit) {
			break
		}
		end += n
	}
	return l.src[l.off:end]
}

func (l *lexer) skip(s string) {
	for range s {
		l.advance()
	}
}

func (l *lexer) scanDash(start position) token {
	l.advance()
	if l.peek() == '-' {
		rest := l.src[l.off:]
		end := 0
		for end < len(rest) && (rest[end] == '-' || unicode.IsLetter(rune(rest[end]))) {
			end++
		}
		if flag := "-" + rest[:end]; flag == "--strict" || flag == "--keep-empty" {
			l.skip(rest[:end])
			return token{kind: tokFlag, text: flag, pos: start}
		}
	}
	if tok, ok := l.unitSuffix(start, "-"); ok {
		return tok
	}
	return token{kind: tokOp, text: "-", pos: start}
}

func (l *lexer) scanString(start position) token {
	from := l.off
	l.advance()
	for {
		if l.off >= len(l.src) {
			return l.fail(start, "literal not terminated")
		}
		switch r := l.advance(); r {
		case '"':
			raw := l.src[from:l.off]
			if !utf8.ValidString(raw) {
				return l.fail(start, "invalid UTF-8 rune")
			}
			s, err := strconv.Unquote(raw)
			if err != nil {
				return l.fail(start, "invalid string literal: "+err.Error())
			}
			return token{kind: tokString, text: s, pos: start}
		case '\n':
			return l.fail(start, "literal not terminated")
		case '\\':
			if l.off >= len(l.src) {
				return l.fail(start, "literal not terminated")
			}
			l.advance()
		}
	}
}

func (l *lexer) scanRawString(start position) token {
	l.advance()
	from := l.off
	for l.off < len(l.src) {
		if l.advance() == '`' {
			s := l.src[from : l.off-1]
			if !utf8.ValidString(s) {
				return l.fail(start, "invalid UTF-8 rune")
			}
			return token{kind: tokString, text: s, pos: start}
		}
	}
	return l.fail(start, "literal not terminated")
}

func (l *lexer) scanRange(start position) token {
	l.advance()
	from := l.off
	end := strings.IndexByte(l.src[from:], ']')
	if end < 0 {
		return l.fail(start, "missing closing ']' in duration")
	}
	text := l.src[from : from+end]
	l.skip(text)
	l.advance()
	d, err := parseRangeDuration(text)
	if err != nil {
		return l.fail(start, err.Error())
	}
	return token{kind: tokRange, dur: d, text: text, pos: start}
}

func (l *lexer) scanOperator(start position, r rune) token {
	l.advance()
	op := string(r)
	switch r {
	case '{', '}', '(', ')', ',', '+', '*', '/', '%', '^':
	case '<', '>':
		if l.peek() == '=' {
			l.advance()
			op += "="
		}
	case '=':
		if p := l.peek(); p == '=' || p == '~' {
			l.advance()
			op += string(p)
		}
	case '!':
		p := l.peek()
		if p != '=' && p != '~' && p != '>' {
			return l.fail(start, "unexpected character '!'")
		}
		l.advance()
		op += string(p)
	case '|':
		if p := l.peek(); p == '=' || p == '~' || p == '>' {
			l.advance()
			op += string(p)
		}
	default:
		return l.fail(start, "unexpected character "+strconv.QuoteRune(r))
	}
	return token{kind: tokOp, text: op, pos: start}
}
