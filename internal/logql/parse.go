package logql

import (
	"math"
	"regexp"
	"strconv"
)

// maxInputSize bounds the query length, as Loki does.
const maxInputSize = 1 << 17

const errNoSelectiveMatcher = "queries require at least one regexp or equality matcher that does not have an empty-compatible value. " +
	"For instance, app=~\".*\" does not meet this requirement, but app=~\".+\" will"

// ParseExpr parses a LogQL query of the supported subset. A rejected query
// returns a *ParseError.
func ParseExpr(input string) (Expr, error) {
	if len(input) >= maxInputSize {
		return nil, &ParseError{Line: 1, Col: 1, Msg: "input size too long"}
	}
	p := &parser{lex: newLexer(input)}
	p.advance()
	e, err := p.parseExpr(0)
	if err != nil {
		return nil, err
	}
	if p.tok.kind != tokEOF {
		return nil, p.unexpected("")
	}
	return e, nil
}

type parser struct {
	lex *lexer
	tok token
}

func (p *parser) advance() { p.tok = p.lex.next() }

// peek returns the token after the current one without consuming it.
func (p *parser) peek() token {
	save := *p.lex
	next := p.lex.next()
	*p.lex = save
	return next
}

// unexpected builds the error for the current token; a lexer error token
// reports its own message.
func (p *parser) unexpected(expecting string) error {
	if p.tok.kind == tokError {
		return errorAt(p.tok.pos, "%s", p.tok.text)
	}
	if expecting == "" {
		return errorAt(p.tok.pos, "syntax error: unexpected %s", p.tok.describe())
	}
	return errorAt(p.tok.pos, "syntax error: unexpected %s, expecting %s", p.tok.describe(), expecting)
}

func (p *parser) expectOp(op string) error {
	if !p.tok.isOp(op) {
		return p.unexpected(op)
	}
	p.advance()
	return nil
}

func (p *parser) expectIdent() (string, error) {
	if p.tok.kind != tokIdent {
		return "", p.unexpected("identifier")
	}
	name := p.tok.text
	p.advance()
	return name, nil
}

func (p *parser) unsupported(what string) error {
	return errorAt(p.tok.pos, "unsupported %s", what)
}

func binaryPrecedence(t token) (op BinaryOp, prec int, ok bool) {
	switch {
	case t.isKeyword("or"):
		return OpOr, 1, true
	case t.isKeyword("and"):
		return OpAnd, 2, true
	case t.isKeyword("unless"):
		return OpUnless, 2, true
	case t.kind != tokOp:
		return "", 0, false
	}
	switch t.text {
	case "==", "!=", ">", ">=", "<", "<=":
		return BinaryOp(t.text), 3, true
	case "+", "-":
		return BinaryOp(t.text), 4, true
	case "*", "/", "%":
		return BinaryOp(t.text), 5, true
	case "^":
		return OpPow, 6, true
	}
	return "", 0, false
}

// parseExpr is a precedence climbing loop over the Prometheus operator
// table: or < and, unless < comparisons < + - < * / % < ^ (right associative).
func (p *parser) parseExpr(minPrec int) (Expr, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for {
		op, prec, ok := binaryPrecedence(p.tok)
		if !ok || prec < minPrec {
			return left, nil
		}
		opTok := p.tok
		p.advance()
		returnBool := false
		if p.tok.isKeyword("bool") {
			returnBool = true
			p.advance()
		}
		if p.tok.isKeyword("on", "ignoring") {
			return nil, p.unsupported("vector matching modifier " + p.tok.text)
		}
		next := prec + 1
		if op == OpPow {
			next = prec
		}
		right, err := p.parseExpr(next)
		if err != nil {
			return nil, err
		}
		left, err = newBinOp(opTok.pos, op, returnBool, left, right)
		if err != nil {
			return nil, err
		}
	}
}

func (p *parser) parsePrimary() (Expr, error) {
	switch {
	case p.tok.isOp("{"):
		sel, err := p.parseSelectorAndStages(false)
		if err != nil {
			return nil, err
		}
		return sel, nil
	case p.tok.isOp("("):
		p.advance()
		e, err := p.parseExpr(0)
		if err != nil {
			return nil, err
		}
		if err := p.expectOp(")"); err != nil {
			return nil, err
		}
		return e, nil
	case p.tok.kind == tokNumber, p.tok.isOp("+", "-"):
		v, err := p.parseSignedNumber()
		if err != nil {
			return nil, err
		}
		return &LiteralExpr{Value: v}, nil
	case p.tok.kind == tokKeyword:
		return p.parseFunction()
	}
	return nil, p.unexpected("")
}

// parseSignedNumber reads a number with an optional leading + or -.
func (p *parser) parseSignedNumber() (float64, error) {
	pos := p.tok.pos
	neg := false
	if p.tok.isOp("+", "-") {
		neg = p.tok.text == "-"
		p.advance()
	}
	if p.tok.kind != tokNumber {
		return 0, p.unexpected("number")
	}
	v, err := strconv.ParseFloat(p.tok.text, 64)
	if err != nil {
		return 0, errorAt(pos, "unable to parse literal as a float: %v", err)
	}
	p.advance()
	if neg {
		v = -v
	}
	return v, nil
}

func (p *parser) parseFunction() (Expr, error) {
	switch w := p.tok.text; w {
	case "count_over_time", "rate", "bytes_over_time", "bytes_rate", "absent_over_time",
		"sum_over_time", "avg_over_time", "min_over_time", "max_over_time":
		return p.parseRangeAggregation()
	case "sum", "count", "avg", "min", "max", "topk", "bottomk":
		return p.parseVectorAggregation()
	case "vector":
		return p.parseVector()
	case "rate_counter", "stddev_over_time", "stdvar_over_time", "quantile_over_time",
		"first_over_time", "last_over_time", "stddev", "stdvar", "sort", "sort_desc",
		"approx_topk", "label_replace", "variants":
		return nil, p.unsupported("function " + w)
	}
	return nil, p.unexpected("")
}

func (p *parser) parseVector() (Expr, error) {
	p.advance()
	if err := p.expectOp("("); err != nil {
		return nil, err
	}
	if p.tok.kind != tokNumber {
		return nil, p.unexpected("number")
	}
	v, err := strconv.ParseFloat(p.tok.text, 64)
	if err != nil {
		return nil, errorAt(p.tok.pos, "unable to parse vector as a float: %v", err)
	}
	p.advance()
	if err := p.expectOp(")"); err != nil {
		return nil, err
	}
	return &VectorExpr{Value: v}, nil
}

func (p *parser) parseGrouping() (*Grouping, error) {
	g := &Grouping{Without: p.tok.text == "without"}
	p.advance()
	if err := p.expectOp("("); err != nil {
		return nil, err
	}
	if p.tok.isOp(")") {
		p.advance()
		return g, nil
	}
	for {
		name, err := p.expectIdent()
		if err != nil {
			return nil, err
		}
		g.Labels = append(g.Labels, name)
		if !p.tok.isOp(",") {
			break
		}
		p.advance()
	}
	if err := p.expectOp(")"); err != nil {
		return nil, err
	}
	return g, nil
}

func (p *parser) parseVectorAggregation() (Expr, error) {
	opTok := p.tok
	op := VectorOp(opTok.text)
	p.advance()
	var grouping *Grouping
	if p.tok.isKeyword("by", "without") {
		g, err := p.parseGrouping()
		if err != nil {
			return nil, err
		}
		grouping = g
	}
	if err := p.expectOp("("); err != nil {
		return nil, err
	}
	var param *token
	if p.tok.kind == tokNumber && p.peek().isOp(",") {
		t := p.tok
		param = &t
		p.advance()
		if err := p.expectOp(","); err != nil {
			return nil, err
		}
	}
	argPos := p.tok.pos
	arg, err := p.parseExpr(0)
	if err != nil {
		return nil, err
	}
	left, ok := arg.(SampleExpr)
	if !ok {
		return nil, errorAt(argPos, "unexpected log selector as argument of %s: a metric expression is required", op)
	}
	if err := p.expectOp(")"); err != nil {
		return nil, err
	}
	if p.tok.isKeyword("by", "without") {
		if grouping != nil {
			return nil, p.unexpected("")
		}
		if grouping, err = p.parseGrouping(); err != nil {
			return nil, err
		}
	}
	e := &VectorAggregationExpr{Op: op, Grouping: grouping, Left: left}
	switch op {
	case VectorTopK, VectorBottomK:
		if param == nil {
			return nil, errorAt(opTok.pos, "parameter required for operation %s", op)
		}
		k, err := strconv.Atoi(param.text)
		if err != nil {
			return nil, errorAt(param.pos, "invalid parameter %s(%s,", op, param.text)
		}
		if k <= 0 {
			return nil, errorAt(param.pos, "invalid parameter (must be greater than 0) %s(%s", op, param.text)
		}
		e.Param = k
	default:
		if param != nil {
			return nil, errorAt(param.pos, "unsupported parameter for operation %s(%s,", op, param.text)
		}
	}
	return e, nil
}

func (p *parser) parseRangeAggregation() (Expr, error) {
	opTok := p.tok
	op := RangeOp(opTok.text)
	p.advance()
	if err := p.expectOp("("); err != nil {
		return nil, err
	}
	if p.tok.kind == tokNumber {
		return nil, errorAt(p.tok.pos, "parameter %s not supported for operation %s", p.tok.text, op)
	}
	e := &RangeAggregationExpr{Op: op}
	if err := p.parseLogRange(e); err != nil {
		return nil, err
	}
	if err := p.expectOp(")"); err != nil {
		return nil, err
	}
	if p.tok.isKeyword("by", "without") {
		g, err := p.parseGrouping()
		if err != nil {
			return nil, err
		}
		e.Grouping = g
	}
	return e, validateRangeAggregation(opTok.pos, e)
}

func validateRangeAggregation(pos position, e *RangeAggregationExpr) error {
	if e.Grouping != nil {
		switch e.Op {
		case RangeAvgOverTime, RangeMinOverTime, RangeMaxOverTime:
		default:
			return errorAt(pos, "grouping not allowed for %s aggregation", e.Op)
		}
	}
	if e.Left.Unwrap() != nil {
		switch e.Op {
		case RangeAvgOverTime, RangeSumOverTime, RangeMaxOverTime, RangeMinOverTime, RangeRate, RangeAbsentOverTime:
			return nil
		}
		return errorAt(pos, "invalid aggregation %s with unwrap", e.Op)
	}
	switch e.Op {
	case RangeBytesOverTime, RangeBytesRate, RangeCountOverTime, RangeRate, RangeAbsentOverTime:
		return nil
	}
	return errorAt(pos, "invalid aggregation %s without unwrap", e.Op)
}

// parseLogRange reads the log range inside a range aggregation. Besides
// {sel} | stages [5m] offset 1h it accepts the stages after the range, the
// selector in parentheses, and the whole range in parentheses.
func (p *parser) parseLogRange(e *RangeAggregationExpr) error {
	if !p.tok.isOp("(") {
		return p.parseLogRangeBody(e)
	}
	p.advance()
	if p.tok.isOp("(") {
		if err := p.parseLogRange(e); err != nil {
			return err
		}
		return p.expectOp(")")
	}
	sel, err := p.parseSelectorAndStages(true)
	if err != nil {
		return err
	}
	e.Left = sel
	if p.tok.kind == tokRange {
		mode := stagesNone
		if len(sel.Pipeline) == 0 {
			mode = stagesAny
		}
		if err := p.parseRangeSuffix(e, mode); err != nil {
			return err
		}
		return p.expectOp(")")
	}
	if err := p.expectOp(")"); err != nil {
		return err
	}
	if p.tok.kind != tokRange {
		return p.unexpected("range")
	}
	mode := stagesNone
	if len(sel.Pipeline) == 0 {
		mode = stagesUnwrapOnly
	}
	return p.parseRangeSuffix(e, mode)
}

func (p *parser) parseLogRangeBody(e *RangeAggregationExpr) error {
	sel, err := p.parseSelectorAndStages(true)
	if err != nil {
		return err
	}
	e.Left = sel
	if p.tok.kind != tokRange {
		return p.unexpected("range")
	}
	mode := stagesNone
	if len(sel.Pipeline) == 0 {
		mode = stagesAny
	}
	return p.parseRangeSuffix(e, mode)
}

// suffixStages tells which stages may follow [range] and its offset: none
// when the selector already carries stages, only an unwrap after a
// parenthesised selector, any stage after a bare selector.
type suffixStages int

const (
	stagesNone suffixStages = iota
	stagesUnwrapOnly
	stagesAny
)

// parseRangeSuffix reads [range], an optional offset and the stages that
// may follow them.
func (p *parser) parseRangeSuffix(e *RangeAggregationExpr, mode suffixStages) error {
	e.Range = p.tok.dur
	p.advance()
	if p.tok.isKeyword("offset") {
		p.advance()
		if p.tok.kind != tokDuration {
			return p.unexpected("duration")
		}
		e.Offset = p.tok.dur
		p.advance()
	}
	if mode == stagesAny || (mode == stagesUnwrapOnly && p.tok.isOp("|") && p.peek().isKeyword("unwrap")) {
		stages, err := p.parseStages(true)
		if err != nil {
			return err
		}
		e.Left.Pipeline = stages
	}
	return nil
}

func (p *parser) parseSelectorAndStages(allowUnwrap bool) (*LogSelectorExpr, error) {
	matchers, err := p.parseSelector()
	if err != nil {
		return nil, err
	}
	stages, err := p.parseStages(allowUnwrap)
	if err != nil {
		return nil, err
	}
	return &LogSelectorExpr{Matchers: matchers, Pipeline: stages}, nil
}

func (p *parser) parseSelector() ([]Matcher, error) {
	open := p.tok.pos
	if err := p.expectOp("{"); err != nil {
		return nil, err
	}
	var matchers []Matcher
	if !p.tok.isOp("}") {
		for {
			m, err := p.parseMatcher()
			if err != nil {
				return nil, err
			}
			matchers = append(matchers, m)
			if !p.tok.isOp(",") {
				break
			}
			p.advance()
		}
	}
	if !p.tok.isOp("}") {
		return nil, p.unexpected("} or ,")
	}
	p.advance()
	for _, m := range matchers {
		if !m.MatchesEmpty() {
			return matchers, nil
		}
	}
	return nil, errorAt(open, "%s", errNoSelectiveMatcher)
}

// parseMatcher reads name op "value" at an identifier.
func (p *parser) parseMatcher() (Matcher, error) {
	name, err := p.expectIdent()
	if err != nil {
		return Matcher{}, err
	}
	return p.parseMatcherRest(name)
}

// parseMatcherRest reads op "value" after the label name was consumed.
func (p *parser) parseMatcherRest(name string) (Matcher, error) {
	var typ MatchType
	switch {
	case p.tok.isOp("="):
		typ = MatchEqual
	case p.tok.isOp("!="):
		typ = MatchNotEqual
	case p.tok.isOp("=~"):
		typ = MatchRegexp
	case p.tok.isOp("!~"):
		typ = MatchNotRegexp
	default:
		return Matcher{}, p.unexpected("= or != or =~ or !~")
	}
	p.advance()
	if p.tok.kind != tokString {
		return Matcher{}, p.unexpected("string")
	}
	m := Matcher{Type: typ, Name: name, Value: p.tok.text}
	if typ == MatchRegexp || typ == MatchNotRegexp {
		if _, err := regexp.Compile(m.Value); err != nil {
			return Matcher{}, errorAt(p.tok.pos, "%v", err)
		}
	}
	p.advance()
	return m, nil
}

// parseStages reads pipeline stages while the current token starts one.
// After an unwrap only label filters may follow.
func (p *parser) parseStages(allowUnwrap bool) ([]Stage, error) {
	var stages []Stage
	afterUnwrap := false
	for {
		switch {
		case p.tok.isOp("|=", "!=", "|~", "!~", "|>", "!>"):
			if afterUnwrap {
				return nil, p.unexpected("|")
			}
			filters, err := p.parseLineFilter()
			if err != nil {
				return nil, err
			}
			stages = append(stages, filters...)
		case p.tok.isOp("|"):
			p.advance()
			if afterUnwrap {
				st, err := p.parseLabelFilterStage()
				if err != nil {
					return nil, err
				}
				stages = append(stages, st)
				continue
			}
			st, err := p.parsePipeStage(allowUnwrap)
			if err != nil {
				return nil, err
			}
			_, afterUnwrap = st.(*UnwrapStage)
			stages = append(stages, st)
		default:
			return stages, nil
		}
	}
}

func (p *parser) parseLineFilter() ([]Stage, error) {
	if p.tok.isOp("|>", "!>") {
		return nil, p.unsupported("pattern line filter " + p.tok.text)
	}
	op := LineFilterOp(p.tok.text)
	p.advance()
	var values []string
	for {
		if p.tok.isKeyword("ip") {
			return nil, p.unsupported("ip() filter")
		}
		if p.tok.kind != tokString {
			return nil, p.unexpected("string")
		}
		values = append(values, p.tok.text)
		p.advance()
		if !p.tok.isKeyword("or") {
			break
		}
		p.advance()
	}
	if op == LineContains || op == LineMatches {
		return []Stage{&LineFilterStage{Op: op, Values: values}}, nil
	}
	stages := make([]Stage, len(values))
	for i, v := range values {
		stages[i] = &LineFilterStage{Op: op, Values: []string{v}}
	}
	return stages, nil
}

func (p *parser) parsePipeStage(allowUnwrap bool) (Stage, error) {
	switch {
	case p.tok.isKeyword("json"):
		p.advance()
		params, err := p.parseExtractions()
		if err != nil {
			return nil, err
		}
		return &JSONStage{Params: params}, nil
	case p.tok.isKeyword("logfmt"):
		p.advance()
		st := &LogfmtStage{}
		for p.tok.kind == tokFlag {
			if p.tok.text == "--strict" {
				st.Strict = true
			} else {
				st.KeepEmpty = true
			}
			p.advance()
		}
		params, err := p.parseExtractions()
		if err != nil {
			return nil, err
		}
		st.Params = params
		return st, nil
	case p.tok.isKeyword("line_format"):
		p.advance()
		if p.tok.kind != tokString {
			return nil, p.unexpected("string")
		}
		st := &LineFormatStage{Template: p.tok.text}
		p.advance()
		return st, nil
	case p.tok.isKeyword("decolorize"):
		p.advance()
		return &DecolorizeStage{}, nil
	case p.tok.isKeyword("label_format"):
		return p.parseLabelFormat()
	case p.tok.isKeyword("drop"):
		p.advance()
		items, err := p.parseNamedMatchers()
		if err != nil {
			return nil, err
		}
		return &DropStage{Items: items}, nil
	case p.tok.isKeyword("keep"):
		p.advance()
		items, err := p.parseNamedMatchers()
		if err != nil {
			return nil, err
		}
		return &KeepStage{Items: items}, nil
	case p.tok.isKeyword("unwrap"):
		if !allowUnwrap {
			return nil, p.unexpected("")
		}
		return p.parseUnwrap()
	case p.tok.isKeyword("regexp", "unpack", "pattern"):
		return nil, p.unsupported("parser stage " + p.tok.text)
	}
	return p.parseLabelFilterStage()
}

func (p *parser) parseLabelFilterStage() (Stage, error) {
	f, err := p.parseLabelFilter(false)
	if err != nil {
		return nil, err
	}
	return &LabelFilterStage{Filter: f}, nil
}

// parseExtractions reads the optional name[="expr"] list after json or logfmt.
func (p *parser) parseExtractions() ([]LabelExtraction, error) {
	if p.tok.kind != tokIdent {
		return nil, nil
	}
	var params []LabelExtraction
	for {
		name, err := p.expectIdent()
		if err != nil {
			return nil, err
		}
		ex := LabelExtraction{Name: name, Expr: name}
		if p.tok.isOp("=") {
			p.advance()
			if p.tok.kind != tokString {
				return nil, p.unexpected("string")
			}
			ex.Expr = p.tok.text
			p.advance()
		}
		params = append(params, ex)
		if !p.tok.isOp(",") {
			return params, nil
		}
		p.advance()
	}
}

func (p *parser) parseLabelFormat() (Stage, error) {
	p.advance()
	st := &LabelFormatStage{}
	for {
		name, err := p.expectIdent()
		if err != nil {
			return nil, err
		}
		if err := p.expectOp("="); err != nil {
			return nil, err
		}
		f := LabelFormat{Name: name}
		switch p.tok.kind {
		case tokIdent:
			f.Rename = true
			f.Value = p.tok.text
		case tokString:
			f.Value = p.tok.text
		default:
			return nil, p.unexpected("identifier or string")
		}
		p.advance()
		st.Formats = append(st.Formats, f)
		if !p.tok.isOp(",") {
			return st, nil
		}
		p.advance()
	}
}

func (p *parser) parseNamedMatchers() ([]NamedMatcher, error) {
	var items []NamedMatcher
	for {
		name, err := p.expectIdent()
		if err != nil {
			return nil, err
		}
		item := NamedMatcher{Name: name}
		if p.tok.isOp("=", "!=", "=~", "!~") {
			m, err := p.parseMatcherRest(name)
			if err != nil {
				return nil, err
			}
			item.Match = &m
		}
		items = append(items, item)
		if !p.tok.isOp(",") {
			return items, nil
		}
		p.advance()
	}
}

func (p *parser) parseUnwrap() (Stage, error) {
	p.advance()
	st := &UnwrapStage{}
	if p.tok.isKeyword("bytes", "duration", "duration_seconds") {
		st.Conv = UnwrapConv(p.tok.text)
		p.advance()
		if err := p.expectOp("("); err != nil {
			return nil, err
		}
		label, err := p.expectIdent()
		if err != nil {
			return nil, err
		}
		st.Label = label
		if err := p.expectOp(")"); err != nil {
			return nil, err
		}
		return st, nil
	}
	label, err := p.expectIdent()
	if err != nil {
		return nil, err
	}
	st.Label = label
	return st, nil
}

func (p *parser) startsLabelFilter() bool {
	return p.tok.kind == tokIdent || p.tok.isOp("(")
}

func (p *parser) continuesFilter() bool {
	return p.tok.isOp(",") || p.startsLabelFilter()
}

// parseLabelFilter reads label filters joined by "and", ",", "or" or
// juxtaposition. The nesting reproduces the precedence of the reference
// grammar: "or" binds loosest, "and" next, and a comma or a juxtaposition
// swallows everything to its right. inOr stops the chain at the next "or",
// which is how the right side of an "or" is delimited.
func (p *parser) parseLabelFilter(inOr bool) (LabelFilter, error) {
	left, err := p.parseLabelFilterAtom()
	if err != nil {
		return nil, err
	}
	for {
		switch {
		case p.continuesFilter():
			right, err := p.parseFilterRest()
			if err != nil {
				return nil, err
			}
			return &BinaryLabelFilter{Left: left, Right: right}, nil
		case p.tok.isKeyword("and"):
			p.advance()
			right, err := p.parseAndOperand()
			if err != nil {
				return nil, err
			}
			left = &BinaryLabelFilter{Left: left, Right: right}
		case p.tok.isKeyword("or") && !inOr:
			p.advance()
			right, err := p.parseLabelFilter(true)
			if err != nil {
				return nil, err
			}
			left = &BinaryLabelFilter{Or: true, Left: left, Right: right}
		default:
			return left, nil
		}
	}
}

// parseFilterRest reads the filter after a comma or a juxtaposition.
func (p *parser) parseFilterRest() (LabelFilter, error) {
	if p.tok.isOp(",") {
		p.advance()
	}
	return p.parseLabelFilter(false)
}

// parseAndOperand reads the right side of "and": one atom, which a comma or
// a juxtaposition extends to the end of the filter.
func (p *parser) parseAndOperand() (LabelFilter, error) {
	atom, err := p.parseLabelFilterAtom()
	if err != nil {
		return nil, err
	}
	if !p.continuesFilter() {
		return atom, nil
	}
	right, err := p.parseFilterRest()
	if err != nil {
		return nil, err
	}
	return &BinaryLabelFilter{Left: atom, Right: right}, nil
}

func (p *parser) parseLabelFilterAtom() (LabelFilter, error) {
	if p.tok.isOp("(") {
		p.advance()
		f, err := p.parseLabelFilter(false)
		if err != nil {
			return nil, err
		}
		if err := p.expectOp(")"); err != nil {
			return nil, err
		}
		return f, nil
	}
	name, err := p.expectIdent()
	if err != nil {
		return nil, err
	}
	if p.tok.isOp("=~", "!~") {
		m, err := p.parseMatcherRest(name)
		if err != nil {
			return nil, err
		}
		return StringLabelFilter{Matcher: m}, nil
	}
	op, ok := cmpOpFor(p.tok.text)
	if p.tok.kind != tokOp || !ok {
		return nil, p.unexpected("= or != or =~ or !~ or > or >= or < or <=")
	}
	if (op == CmpEqual || op == CmpNotEqual) && p.peek().kind == tokString && p.tok.text != "==" {
		m, err := p.parseMatcherRest(name)
		if err != nil {
			return nil, err
		}
		return StringLabelFilter{Matcher: m}, nil
	}
	p.advance()
	return p.parseComparison(name, op)
}

func cmpOpFor(text string) (CmpOp, bool) {
	switch text {
	case "=", "==":
		return CmpEqual, true
	case "!=":
		return CmpNotEqual, true
	case ">":
		return CmpGreater, true
	case ">=":
		return CmpGreaterEqual, true
	case "<":
		return CmpLess, true
	case "<=":
		return CmpLessEqual, true
	}
	return "", false
}

// parseComparison reads the value of a numeric, duration or bytes filter
// after the operator was consumed.
func (p *parser) parseComparison(name string, op CmpOp) (LabelFilter, error) {
	switch {
	case p.tok.kind == tokDuration:
		f := DurationLabelFilter{Name: name, Op: op, Value: p.tok.dur}
		p.advance()
		return f, nil
	case p.tok.kind == tokBytes:
		f := BytesLabelFilter{Name: name, Op: op, Value: p.tok.size}
		p.advance()
		return f, nil
	case p.tok.isKeyword("ip"):
		return nil, p.unsupported("ip() filter")
	case p.tok.kind == tokNumber, p.tok.isOp("+", "-"):
		v, err := p.parseSignedNumber()
		if err != nil {
			return nil, err
		}
		return NumericLabelFilter{Name: name, Op: op, Value: v}, nil
	}
	return nil, p.unexpected("number, duration or bytes size")
}

func newBinOp(pos position, op BinaryOp, returnBool bool, l, r Expr) (Expr, error) {
	left, ok := l.(SampleExpr)
	if !ok {
		return nil, errorAt(pos, "unexpected type for left leg of binary operation (%s): log selector", op)
	}
	right, ok := r.(SampleExpr)
	if !ok {
		return nil, errorAt(pos, "unexpected type for right leg of binary operation (%s): log selector", op)
	}
	ll, lok := left.(*LiteralExpr)
	rl, rok := right.(*LiteralExpr)
	if op == OpAnd || op == OpOr || op == OpUnless {
		if lok {
			return nil, errorAt(pos, "unexpected literal for left leg of logical/set binary operation (%s): %f", op, ll.Value)
		}
		if rok {
			return nil, errorAt(pos, "unexpected literal for right leg of logical/set binary operation (%s): %f", op, rl.Value)
		}
	}
	if lok && rok {
		return &LiteralExpr{Value: foldLiterals(op, ll.Value, rl.Value)}, nil
	}
	return &BinOpExpr{Op: op, Left: left, Right: right, ReturnBool: returnBool}, nil
}

func foldLiterals(op BinaryOp, a, b float64) float64 {
	switch op {
	case OpAdd:
		return a + b
	case OpSub:
		return a - b
	case OpMul:
		return a * b
	case OpDiv:
		if b == 0 {
			return math.NaN()
		}
		return a / b
	case OpMod:
		if b == 0 {
			return math.NaN()
		}
		return math.Mod(a, b)
	case OpPow:
		return math.Pow(a, b)
	}
	cmp := false
	switch op {
	case OpEq:
		cmp = a == b
	case OpNeq:
		cmp = a != b
	case OpGt:
		cmp = a > b
	case OpGte:
		cmp = a >= b
	case OpLt:
		cmp = a < b
	case OpLte:
		cmp = a <= b
	}
	if cmp {
		return 1
	}
	return 0
}
