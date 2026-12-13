// Package logql is grayloki's own lexer, parser and AST for the subset of
// LogQL that Grafana's Loki datasource sends. It shares no code with Loki.
//
// Parsed trees render back to canonical LogQL with String. Constructs outside
// the subset are rejected with a *ParseError.
package logql

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Expr is a parsed query: a *LogSelectorExpr or a SampleExpr.
type Expr interface {
	// String renders canonical LogQL. The text parses back to an equal tree,
	// except for label names that are not plain identifiers (rendered quoted)
	// and non-finite literals (NaN, +Inf), which LogQL cannot spell.
	String() string
	expr()
}

// SampleExpr is an Expr that evaluates to numbers: range and vector
// aggregations, binary operations, literals and vector(n).
type SampleExpr interface {
	Expr
	sample()
}

// MatchType is the operator of a label matcher.
type MatchType string

const (
	MatchEqual     MatchType = "="
	MatchNotEqual  MatchType = "!="
	MatchRegexp    MatchType = "=~"
	MatchNotRegexp MatchType = "!~"
)

// Matcher is a label matcher such as service_name="db". Regular
// expressions are anchored, as in Prometheus.
type Matcher struct {
	Type  MatchType
	Name  string
	Value string
}

// MatchesEmpty reports whether the matcher accepts an absent or empty label.
// Regular expressions are anchored, but on the empty string any match is a
// full match, so the pattern is used as written.
func (m Matcher) MatchesEmpty() bool {
	switch m.Type {
	case MatchEqual:
		return m.Value == ""
	case MatchNotEqual:
		return m.Value != ""
	}
	re, err := regexp.Compile(m.Value)
	if err != nil {
		return false
	}
	if m.Type == MatchRegexp {
		return re.MatchString("")
	}
	return !re.MatchString("")
}

func (m Matcher) String() string {
	return quoteLabelName(m.Name) + string(m.Type) + strconv.Quote(m.Value)
}

func quoteLabelName(name string) string {
	for i, r := range name {
		ok := r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (i > 0 && r >= '0' && r <= '9')
		if !ok {
			return strconv.Quote(name)
		}
	}
	return name
}

// LogSelectorExpr is a stream selector with an optional pipeline. Inside a
// range aggregation the pipeline may end with an UnwrapStage followed by
// label filters.
type LogSelectorExpr struct {
	Matchers []Matcher
	Pipeline []Stage
}

func (*LogSelectorExpr) expr() {}

func (e *LogSelectorExpr) String() string {
	var sb strings.Builder
	sb.WriteByte('{')
	for i, m := range e.Matchers {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(m.String())
	}
	sb.WriteByte('}')
	for _, s := range e.Pipeline {
		sb.WriteByte(' ')
		sb.WriteString(s.String())
	}
	return sb.String()
}

// Unwrap returns the unwrap stage of the pipeline, or nil.
func (e *LogSelectorExpr) Unwrap() *UnwrapStage {
	for _, s := range e.Pipeline {
		if u, ok := s.(*UnwrapStage); ok {
			return u
		}
	}
	return nil
}

// Stage is one step of a log pipeline.
type Stage interface {
	String() string
	stage()
}

// LineFilterOp is the operator of a line filter.
type LineFilterOp string

const (
	LineContains    LineFilterOp = "|="
	LineNotContains LineFilterOp = "!="
	LineMatches     LineFilterOp = "|~"
	LineNotMatches  LineFilterOp = "!~"
)

// LineFilterStage keeps or drops lines by substring or regular expression.
// Several Values joined by "or" are only possible for the positive
// operators; "!= a or b" is parsed into two stages, which is the same filter.
type LineFilterStage struct {
	Op     LineFilterOp
	Values []string
}

func (*LineFilterStage) stage() {}

func (s *LineFilterStage) String() string {
	var sb strings.Builder
	sb.WriteString(string(s.Op))
	for i, v := range s.Values {
		if i > 0 {
			sb.WriteString(" or")
		}
		sb.WriteByte(' ')
		sb.WriteString(strconv.Quote(v))
	}
	return sb.String()
}

// LabelExtraction is one name="expression" pair of "| json" and "| logfmt".
type LabelExtraction struct {
	Name string
	Expr string
}

func joinExtractions(params []LabelExtraction) string {
	parts := make([]string, len(params))
	for i, p := range params {
		parts[i] = p.Name + "=" + strconv.Quote(p.Expr)
	}
	return strings.Join(parts, ",")
}

// JSONStage is "| json" with optional label extractions.
type JSONStage struct {
	Params []LabelExtraction
}

func (*JSONStage) stage() {}

func (s *JSONStage) String() string {
	if len(s.Params) == 0 {
		return "| json"
	}
	return "| json " + joinExtractions(s.Params)
}

// LogfmtStage is "| logfmt" with optional flags and label extractions.
type LogfmtStage struct {
	Strict    bool
	KeepEmpty bool
	Params    []LabelExtraction
}

func (*LogfmtStage) stage() {}

func (s *LogfmtStage) String() string {
	var sb strings.Builder
	sb.WriteString("| logfmt")
	if s.Strict {
		sb.WriteString(" --strict")
	}
	if s.KeepEmpty {
		sb.WriteString(" --keep-empty")
	}
	if len(s.Params) > 0 {
		sb.WriteByte(' ')
		sb.WriteString(joinExtractions(s.Params))
	}
	return sb.String()
}

// LabelFilterStage is "| <label filter>".
type LabelFilterStage struct {
	Filter LabelFilter
}

func (*LabelFilterStage) stage() {}

func (s *LabelFilterStage) String() string { return "| " + s.Filter.String() }

// NamedMatcher is an item of drop and keep: a bare label name (Match nil)
// or a matcher on the label.
type NamedMatcher struct {
	Name  string
	Match *Matcher
}

func (n NamedMatcher) String() string {
	if n.Match != nil {
		return n.Match.String()
	}
	return n.Name
}

func joinNamedMatchers(items []NamedMatcher) string {
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = it.String()
	}
	return strings.Join(parts, ",")
}

// DropStage is "| drop a, b=\"x\"".
type DropStage struct {
	Items []NamedMatcher
}

func (*DropStage) stage() {}

func (s *DropStage) String() string { return "| drop " + joinNamedMatchers(s.Items) }

// KeepStage is "| keep a, b=\"x\"".
type KeepStage struct {
	Items []NamedMatcher
}

func (*KeepStage) stage() {}

func (s *KeepStage) String() string { return "| keep " + joinNamedMatchers(s.Items) }

// LineFormatStage is "| line_format \"template\"".
type LineFormatStage struct {
	Template string
}

func (*LineFormatStage) stage() {}

func (s *LineFormatStage) String() string { return "| line_format " + strconv.Quote(s.Template) }

// DecolorizeStage is "| decolorize".
type DecolorizeStage struct{}

func (*DecolorizeStage) stage() {}

func (*DecolorizeStage) String() string { return "| decolorize" }

// LabelFormat is one item of label_format: Name=Value renames when Rename is
// set (Value is a label name), otherwise Value is a template.
type LabelFormat struct {
	Name   string
	Value  string
	Rename bool
}

// LabelFormatStage is "| label_format a=b, c=\"{{.d}}\"".
type LabelFormatStage struct {
	Formats []LabelFormat
}

func (*LabelFormatStage) stage() {}

func (s *LabelFormatStage) String() string {
	parts := make([]string, len(s.Formats))
	for i, f := range s.Formats {
		if f.Rename {
			parts[i] = f.Name + "=" + f.Value
		} else {
			parts[i] = f.Name + "=" + strconv.Quote(f.Value)
		}
	}
	return "| label_format " + strings.Join(parts, ",")
}

// UnwrapConv converts the unwrapped label before it is used as a number.
type UnwrapConv string

const (
	UnwrapPlain           UnwrapConv = ""
	UnwrapBytes           UnwrapConv = "bytes"
	UnwrapDuration        UnwrapConv = "duration"
	UnwrapDurationSeconds UnwrapConv = "duration_seconds"
)

// UnwrapStage is "| unwrap label" or "| unwrap bytes(label)". It is only
// valid inside a range aggregation and ends the pipeline except for label
// filters.
type UnwrapStage struct {
	Label string
	Conv  UnwrapConv
}

func (*UnwrapStage) stage() {}

func (s *UnwrapStage) String() string {
	if s.Conv == UnwrapPlain {
		return "| unwrap " + s.Label
	}
	return fmt.Sprintf("| unwrap %s(%s)", s.Conv, s.Label)
}

// LabelFilter is a condition on a label inside "| <label filter>".
type LabelFilter interface {
	String() string
	labelFilter()
}

// StringLabelFilter compares a label with a string or a regular expression.
type StringLabelFilter struct {
	Matcher Matcher
}

func (StringLabelFilter) labelFilter() {}

func (f StringLabelFilter) String() string { return f.Matcher.String() }

// CmpOp is a comparison operator of numeric, duration and bytes filters.
type CmpOp string

const (
	CmpEqual        CmpOp = "=="
	CmpNotEqual     CmpOp = "!="
	CmpGreater      CmpOp = ">"
	CmpGreaterEqual CmpOp = ">="
	CmpLess         CmpOp = "<"
	CmpLessEqual    CmpOp = "<="
)

// NumericLabelFilter compares a label, read as a number, with a number.
type NumericLabelFilter struct {
	Name  string
	Op    CmpOp
	Value float64
}

func (NumericLabelFilter) labelFilter() {}

func (f NumericLabelFilter) String() string {
	return f.Name + string(f.Op) + formatNumber(f.Value)
}

// DurationLabelFilter compares a label, read as a duration, with a duration.
type DurationLabelFilter struct {
	Name  string
	Op    CmpOp
	Value time.Duration
}

func (DurationLabelFilter) labelFilter() {}

func (f DurationLabelFilter) String() string { return f.Name + string(f.Op) + f.Value.String() }

// BytesLabelFilter compares a label, read as a byte size, with a size.
type BytesLabelFilter struct {
	Name  string
	Op    CmpOp
	Value uint64
}

func (BytesLabelFilter) labelFilter() {}

func (f BytesLabelFilter) String() string {
	size := strconv.FormatUint(f.Value, 10)
	if f.Value == 0 {
		size = "0.0" // "0B" would lex as a binary literal prefix
	}
	return f.Name + string(f.Op) + size + "B"
}

// BinaryLabelFilter combines two filters with and (the comma, "and" and
// juxtaposition) or with or. Nesting follows the parse order, so String
// parenthesises every node.
type BinaryLabelFilter struct {
	Or    bool
	Left  LabelFilter
	Right LabelFilter
}

func (*BinaryLabelFilter) labelFilter() {}

func (f *BinaryLabelFilter) String() string {
	op := " , "
	if f.Or {
		op = " or "
	}
	return "( " + f.Left.String() + op + f.Right.String() + " )"
}

// RangeOp is a range aggregation function.
type RangeOp string

const (
	RangeCountOverTime  RangeOp = "count_over_time"
	RangeRate           RangeOp = "rate"
	RangeBytesOverTime  RangeOp = "bytes_over_time"
	RangeBytesRate      RangeOp = "bytes_rate"
	RangeAbsentOverTime RangeOp = "absent_over_time"
	RangeSumOverTime    RangeOp = "sum_over_time"
	RangeAvgOverTime    RangeOp = "avg_over_time"
	RangeMinOverTime    RangeOp = "min_over_time"
	RangeMaxOverTime    RangeOp = "max_over_time"
)

// formatNumber renders v in plain decimal form.
func formatNumber(v float64) string {
	return keepNegativeZero(strconv.FormatFloat(v, 'f', -1, 64))
}

// keepNegativeZero turns "-0" into "-0.0": the lexer reads "-0" as a duration.
func keepNegativeZero(s string) string {
	if s == "-0" {
		return "-0.0"
	}
	return s
}

// Grouping is a by (...) or without (...) clause. A non-nil Grouping with no
// labels and Without unset is an explicit by (); it is kept so that String
// renders it back, and it is equivalent to no grouping at all (nil).
type Grouping struct {
	Without bool
	Labels  []string
}

func (g Grouping) String() string {
	kw := "by"
	if g.Without {
		kw = "without"
	}
	return fmt.Sprintf(" %s (%s)", kw, strings.Join(g.Labels, ","))
}

// RangeAggregationExpr is fn({selector} | pipeline [range] offset o) with an
// optional trailing grouping for avg, min and max.
type RangeAggregationExpr struct {
	Op       RangeOp
	Left     *LogSelectorExpr
	Range    time.Duration
	Offset   time.Duration
	Grouping *Grouping
}

func (*RangeAggregationExpr) expr()   {}
func (*RangeAggregationExpr) sample() {}

func (e *RangeAggregationExpr) String() string {
	var sb strings.Builder
	sb.WriteString(string(e.Op))
	sb.WriteByte('(')
	sb.WriteString(e.Left.String())
	sb.WriteString("[" + formatRangeDuration(e.Range) + "]")
	if e.Offset != 0 {
		sb.WriteString(" offset " + e.Offset.String())
	}
	sb.WriteByte(')')
	if e.Grouping != nil {
		sb.WriteString(e.Grouping.String())
	}
	return sb.String()
}

// VectorOp is a vector aggregation operator.
type VectorOp string

const (
	VectorSum     VectorOp = "sum"
	VectorCount   VectorOp = "count"
	VectorAvg     VectorOp = "avg"
	VectorMin     VectorOp = "min"
	VectorMax     VectorOp = "max"
	VectorTopK    VectorOp = "topk"
	VectorBottomK VectorOp = "bottomk"
)

// VectorAggregationExpr is sum by (a) (expr). Param is k for topk and
// bottomk and zero otherwise; Grouping is nil without by or without.
type VectorAggregationExpr struct {
	Op       VectorOp
	Param    int
	Grouping *Grouping
	Left     SampleExpr
}

func (*VectorAggregationExpr) expr()   {}
func (*VectorAggregationExpr) sample() {}

func (e *VectorAggregationExpr) String() string {
	var sb strings.Builder
	sb.WriteString(string(e.Op))
	if e.Grouping != nil {
		sb.WriteString(e.Grouping.String())
	}
	sb.WriteByte('(')
	if e.Op == VectorTopK || e.Op == VectorBottomK {
		sb.WriteString(strconv.Itoa(e.Param) + ",")
	}
	sb.WriteString(e.Left.String())
	sb.WriteByte(')')
	return sb.String()
}

// BinaryOp is an arithmetic, comparison or set operator.
type BinaryOp string

const (
	OpAdd    BinaryOp = "+"
	OpSub    BinaryOp = "-"
	OpMul    BinaryOp = "*"
	OpDiv    BinaryOp = "/"
	OpMod    BinaryOp = "%"
	OpPow    BinaryOp = "^"
	OpEq     BinaryOp = "=="
	OpNeq    BinaryOp = "!="
	OpGt     BinaryOp = ">"
	OpGte    BinaryOp = ">="
	OpLt     BinaryOp = "<"
	OpLte    BinaryOp = "<="
	OpAnd    BinaryOp = "and"
	OpOr     BinaryOp = "or"
	OpUnless BinaryOp = "unless"
)

// BinOpExpr is a binary operation; ReturnBool is set by the bool modifier.
// An operation between two literals never survives parsing: it is folded
// into one LiteralExpr.
type BinOpExpr struct {
	Op         BinaryOp
	Left       SampleExpr
	Right      SampleExpr
	ReturnBool bool
}

func (*BinOpExpr) expr()   {}
func (*BinOpExpr) sample() {}

func (e *BinOpExpr) String() string {
	op := string(e.Op)
	if e.ReturnBool {
		op += " bool"
	}
	return "(" + e.Left.String() + " " + op + " " + e.Right.String() + ")"
}

// LiteralExpr is a scalar such as 5 or -0.5.
type LiteralExpr struct {
	Value float64
}

func (*LiteralExpr) expr()   {}
func (*LiteralExpr) sample() {}

func (e *LiteralExpr) String() string { return keepNegativeZero(fmt.Sprint(e.Value)) }

// VectorExpr is vector(n), a single series with no labels.
type VectorExpr struct {
	Value float64
}

func (*VectorExpr) expr()   {}
func (*VectorExpr) sample() {}

func (e *VectorExpr) String() string {
	return "vector(" + formatNumber(e.Value) + ")"
}
