package translate

import (
	"fmt"
	"math"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"grayloki/internal/logql"
)

// predicate is the Lucene form of one test on a message. query selects at
// least every row the test accepts; "" selects all rows. When exact is set,
// count selects exactly those rows as Graylog indexed them, so an aggregate may
// use it without reading rows. none means that no row can pass.
type predicate struct {
	query string
	count string
	exact bool
	none  bool
}

var (
	everyRow = predicate{exact: true}
	noRow    = predicate{exact: true, none: true}
)

func exactly(query string) predicate { return predicate{query: query, count: query, exact: true} }

func constant(accepts bool) predicate {
	if accepts {
		return everyRow
	}
	return noRow
}

func (p predicate) and(other predicate) predicate {
	if p.none || other.none {
		return noRow
	}
	join := func(a, b string) string {
		if a == "" || b == "" {
			return a + b
		}
		return a + " AND " + b
	}
	return predicate{
		query: join(p.query, other.query),
		count: join(p.count, other.count),
		exact: p.exact && other.exact,
	}
}

func (p predicate) or(other predicate) predicate {
	switch {
	case p.none:
		return other
	case other.none:
		return p
	case (p.exact && p.count == "") || (other.exact && other.count == ""):
		return everyRow
	}
	result := predicate{exact: p.exact && other.exact}
	if p.query != "" && other.query != "" {
		result.query = anyOf(p.query, other.query)
	}
	if result.exact {
		result.count = anyOf(p.count, other.count)
	}
	return result
}

// anyOf joins clauses into one parenthesized disjunction. A purely negative
// clause inside OR matches nothing in Lucene, so it gets a positive base.
func anyOf(clauses ...string) string {
	if len(clauses) == 1 {
		return clauses[0]
	}
	parts := make([]string, len(clauses))
	for i, clause := range clauses {
		switch {
		case strings.HasPrefix(clause, "NOT "):
			clause = "(*:* AND " + clause + ")"
		case strings.Contains(clause, " AND "):
			clause = "(" + clause + ")"
		}
		parts[i] = clause
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

type searchKind int

const (
	unknownSearchKind searchKind = iota
	textSearch
	keywordSearch
	integerSearch
	decimalSearch
)

// searchKind says how Graylog indexed a field. Types that differ between index
// sets are reported as compound(...) and stay unknown. source is analysed into
// one lowercased term, which is a keyword over the lowercased value that
// grayloki shows.
func (m Model) searchKind(field string) searchKind {
	switch field {
	case "source":
		return keywordSearch
	case "message", "full_message":
		return textSearch
	}
	for _, info := range m.FieldTypes {
		if info.Name != field {
			continue
		}
		switch info.Type.Type {
		case "string":
			if slices.Contains(info.Type.Properties, "full-text-search") {
				return textSearch
			}
			if slices.Contains(info.Type.Properties, "enumerable") {
				return keywordSearch
			}
		case "long", "int", "short", "byte":
			return integerSearch
		case "double", "float":
			return decimalSearch
		}
	}
	return unknownSearchKind
}

func safeField(field string) bool {
	return field != "" && !strings.ContainsFunc(field, func(char rune) bool {
		return char != '_' && char != '.' && char != '-' &&
			!(char >= 'a' && char <= 'z') && !(char >= 'A' && char <= 'Z') && !(char >= '0' && char <= '9')
	})
}

func queryField(field string) string { return strings.ReplaceAll(field, "-", `\-`) }

// present and missing treat a literal dash as an absent value: the messages API
// renders an absent cell as "-".
func present(field string, kind searchKind) string {
	if kind == keywordSearch {
		return "_exists_:" + queryField(field) + " AND NOT (" + onlyDash(field) + ")"
	}
	return "_exists_:" + queryField(field)
}

func missing(field string, kind searchKind) []string {
	clauses := []string{"NOT _exists_:" + queryField(field)}
	if kind == keywordSearch {
		clauses = append(clauses, onlyDash(field))
	}
	return clauses
}

// onlyDash selects the value "-", but no list that holds another item beside it.
func onlyDash(field string) string {
	name := queryField(field)
	return fmt.Sprintf(`%s:"-" AND NOT %s:{"-" TO *] AND NOT %s:[* TO "-"}`, name, name, name)
}

// fieldPredicate translates a matcher on one field. absent is the value that a
// message without the field shows.
func (m Model) fieldPredicate(field string, matcher logql.Matcher, absent string) (predicate, error) {
	test, err := compileMatcher(matcher, field == "source")
	if err != nil {
		return predicate{}, err
	}
	negative := matcher.Type == logql.MatchNotEqual || matcher.Type == logql.MatchNotRegexp
	kind := m.searchKind(field)
	searchable := safeField(field) && kind != unknownSearchKind && kind != decimalSearch
	// partial keeps what is certain about a matcher Lucene cannot express.
	partial := predicate{}
	if !test(absent) && !negative && safeField(field) && kind != unknownSearchKind {
		partial.query = "_exists_:" + queryField(field)
	}
	shape := matcherShape(matcher, field == "source")
	if shape.nonEmpty {
		switch {
		case absent != "":
			return constant(!negative), nil
		case !searchable || kind == textSearch:
			return partial, nil
		case negative:
			return exactly(anyOf(missing(field, kind)...)), nil
		default:
			return exactly(present(field, kind)), nil
		}
	}
	if !shape.finite {
		return partial, nil
	}
	var clauses []string
	exact, acceptsMissing := true, false
	for _, term := range shape.terms {
		if term.prefix && term.text == "" {
			return constant(!negative), nil
		}
		if term.matches(absent) {
			acceptsMissing = true
		}
		if !term.prefix && (term.text == "" || term.text == "-") {
			// neither is ever the value of a stored field.
			continue
		}
		if !searchable {
			return partial, nil
		}
		clause, ok := term.query(field, kind)
		if !ok {
			return partial, nil
		}
		exact = exact && kind != textSearch
		clauses = append(clauses, clause)
	}
	if acceptsMissing {
		if !searchable || kind == textSearch {
			return predicate{}, nil
		}
		if negative && len(clauses) == 0 {
			return exactly(present(field, kind)), nil
		}
		clauses = append(clauses, missing(field, kind)...)
	}
	if len(clauses) == 0 {
		return constant(negative), nil
	}
	result := predicate{query: anyOf(clauses...), count: anyOf(clauses...), exact: exact}
	if !negative {
		return result, nil
	}
	if !exact || kind == integerSearch {
		// an integer field indexes 1.5 as 1, so its negation could drop a row
		// that passes; counts follow the index.
		result.query = ""
	} else {
		result.query = "NOT " + result.query
	}
	result.count = "NOT " + result.count
	return result, nil
}

// shape is what a matcher accepts, before negation: a finite set of values and
// value prefixes, or every non-empty value.
type shape struct {
	terms    []shapeTerm
	finite   bool
	nonEmpty bool
}

type shapeTerm struct {
	text   string
	prefix bool
}

func (t shapeTerm) matches(value string) bool {
	return value == t.text || (t.prefix && strings.HasPrefix(value, t.text))
}

func (t shapeTerm) query(field string, kind searchKind) (string, bool) {
	// graylog indexes the elements of an array, never its JSON text.
	if strings.HasPrefix(t.text, "[") || strings.ContainsFunc(t.text, unicode.IsControl) {
		return "", false
	}
	name := queryField(field)
	switch kind {
	case integerSearch:
		if n, err := strconv.ParseInt(t.text, 10, 64); t.prefix || err != nil || strconv.FormatInt(n, 10) != t.text {
			return "", false
		}
	case textSearch:
		if t.prefix || !strings.ContainsFunc(t.text, func(char rune) bool { return unicode.IsLetter(char) || unicode.IsDigit(char) }) {
			return "", false
		}
	}
	if !t.prefix {
		return name + ":\"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(t.text) + "\"", true
	}
	var escaped strings.Builder
	for _, char := range t.text {
		switch {
		case unicode.IsLetter(char) || unicode.IsDigit(char) || char == '_' || char == '.':
		case char > unicode.MaxASCII || char == '<' || char == '>':
			// lucene has no escape for < and >.
			return "", false
		default:
			escaped.WriteByte('\\')
		}
		escaped.WriteRune(char)
	}
	if strings.HasPrefix("-", t.text) {
		return "", false
	}
	return name + ":" + escaped.String() + "*", true
}

const maxShapeTerms = 200

func matcherShape(matcher logql.Matcher, fold bool) shape {
	text := func(value string) string {
		if fold {
			return foldSource(value)
		}
		return value
	}
	if matcher.Type == logql.MatchEqual || matcher.Type == logql.MatchNotEqual {
		if matcher.Value == "" {
			return shape{terms: []shapeTerm{{}}, finite: true}
		}
		return shape{terms: []shapeTerm{{text: text(matcher.Value)}}, finite: true}
	}
	expr, err := syntax.Parse(matcher.Value, syntax.Perl|syntax.DotNL)
	if err != nil {
		return shape{}
	}
	expr = expr.Simplify()
	if inner := uncapture(expr); inner.Op == syntax.OpPlus && uncapture(inner.Sub[0]).Op == syntax.OpAnyChar {
		return shape{nonEmpty: true}
	}
	terms, ok := regexTerms(expr, fold, true)
	if !ok {
		return shape{}
	}
	for i := range terms {
		terms[i].text = text(terms[i].text)
	}
	return shape{terms: terms, finite: true}
}

func uncapture(expr *syntax.Regexp) *syntax.Regexp {
	for expr.Op == syntax.OpCapture {
		expr = expr.Sub[0]
	}
	return expr
}

// regexTerms expands an anchored expression into the values it accepts. Only
// the end of the whole expression (last) may be open, as in "gate.*".
func regexTerms(expr *syntax.Regexp, fold, last bool) ([]shapeTerm, bool) {
	switch expr.Op {
	case syntax.OpEmptyMatch:
		return []shapeTerm{{}}, true
	case syntax.OpLiteral:
		if expr.Flags&syntax.FoldCase != 0 && !fold {
			return nil, false
		}
		return []shapeTerm{{text: string(expr.Rune)}}, true
	case syntax.OpCharClass:
		var terms []shapeTerm
		for i := 0; i < len(expr.Rune); i += 2 {
			if len(terms)+int(expr.Rune[i+1]-expr.Rune[i]) >= maxShapeTerms {
				return nil, false
			}
			for char := expr.Rune[i]; char <= expr.Rune[i+1]; char++ {
				terms = append(terms, shapeTerm{text: string(char)})
			}
		}
		return terms, true
	case syntax.OpCapture:
		return regexTerms(expr.Sub[0], fold, last)
	case syntax.OpQuest:
		terms, ok := regexTerms(expr.Sub[0], fold, last)
		return append(terms, shapeTerm{}), ok && len(terms) < maxShapeTerms
	case syntax.OpStar:
		if last && uncapture(expr.Sub[0]).Op == syntax.OpAnyChar {
			return []shapeTerm{{prefix: true}}, true
		}
	case syntax.OpAlternate:
		var terms []shapeTerm
		for _, sub := range expr.Sub {
			more, ok := regexTerms(sub, fold, last)
			if !ok || len(terms)+len(more) > maxShapeTerms {
				return nil, false
			}
			terms = append(terms, more...)
		}
		return terms, true
	case syntax.OpConcat:
		terms := []shapeTerm{{}}
		for i, sub := range expr.Sub {
			if (i == 0 && sub.Op == syntax.OpBeginText) || (last && i == len(expr.Sub)-1 && sub.Op == syntax.OpEndText) {
				continue
			}
			more, ok := regexTerms(sub, fold, last && i == len(expr.Sub)-1)
			if !ok || len(terms)*len(more) > maxShapeTerms {
				return nil, false
			}
			product := make([]shapeTerm, 0, len(terms)*len(more))
			for _, head := range terms {
				for _, tail := range more {
					product = append(product, shapeTerm{text: head.text + tail.text, prefix: tail.prefix})
				}
			}
			terms = product
		}
		return terms, true
	}
	return nil, false
}

// levelCodes are the syslog severities behind each level name.
var levelCodes = []struct {
	name  string
	codes []string
}{
	{"critical", []string{"0", "1", "2"}}, {"error", []string{"3"}}, {"warn", []string{"4"}},
	{"info", []string{"5", "6"}}, {"debug", []string{"7"}},
}

// levelPredicate selects the severities whose names pass. Any other number and
// a missing level show as unknown. A level stored as text has too many
// spellings to list and stays with the row check.
func (m Model) levelPredicate(matcher logql.Matcher) (predicate, error) {
	test, err := compileMatcher(matcher, false)
	if err != nil {
		return predicate{}, err
	}
	var accepted, rejected []string
	for _, level := range levelCodes {
		if test(level.name) {
			accepted = append(accepted, level.codes...)
		} else {
			rejected = append(rejected, level.codes...)
		}
	}
	unknown := test(levelUnknown)
	if m.searchKind("level") != integerSearch {
		return predicate{}, nil
	}
	switch {
	case unknown && len(rejected) == 0:
		return everyRow, nil
	case unknown:
		return exactly("NOT level:" + anyOf(rejected...)), nil
	case len(accepted) == 0:
		return noRow, nil
	default:
		return exactly("level:" + anyOf(accepted...)), nil
	}
}

// namePredicate translates a matcher on an entry label: a stream label, or a
// structured metadata name when metadata is set.
func (m Model) namePredicate(matcher logql.Matcher, metadata bool) (predicate, error) {
	switch matcher.Name {
	case "level", detectedLevel:
		return m.levelPredicate(matcher)
	}
	if field, label := m.labelField(matcher.Name); label {
		if field == "" {
			return predicate{}, nil
		}
		absent := ""
		if matcher.Name == serviceName {
			absent = unknownService
		}
		return m.fieldPredicate(field, matcher, absent)
	}
	test, err := compileMatcher(matcher, false)
	if err != nil {
		return predicate{}, err
	}
	if !metadata {
		// no entry carries a stream label of this name.
		return constant(test("")), nil
	}
	fields := m.metadataFields(matcher.Name)
	if len(fields) == 0 {
		return predicate{}, nil
	}
	if len(fields) == 1 {
		return m.fieldPredicate(fields[0], matcher, "")
	}
	// the row decides which of the fields takes the name.
	if test("") || matcher.Type == logql.MatchNotEqual || matcher.Type == logql.MatchNotRegexp {
		return predicate{}, nil
	}
	result := noRow
	for _, field := range fields {
		one, err := m.fieldPredicate(field, matcher, "")
		if err != nil {
			return predicate{}, err
		}
		result = result.or(one)
	}
	result.exact = false
	return result, nil
}

func (m Model) labelFilterPredicate(filter logql.LabelFilter) (predicate, error) {
	switch filter := filter.(type) {
	case logql.StringLabelFilter:
		return m.namePredicate(filter.Matcher, true)
	case logql.NumericLabelFilter:
		return m.numberPredicate(filter), nil
	case logql.DurationLabelFilter:
		return m.existsPredicate(filter.Name), nil
	case logql.BytesLabelFilter:
		return m.existsPredicate(filter.Name), nil
	case *logql.BinaryLabelFilter:
		left, err := m.labelFilterPredicate(filter.Left)
		if err != nil {
			return predicate{}, err
		}
		right, err := m.labelFilterPredicate(filter.Right)
		if err != nil {
			return predicate{}, err
		}
		if filter.Or {
			return left.or(right), nil
		}
		return left.and(right), nil
	default:
		return predicate{}, nil
	}
}

// existsPredicate covers typed filters: they reject a missing label and keep a
// value they cannot convert.
func (m Model) existsPredicate(name string) predicate {
	fields := m.metadataFields(name)
	clauses := make([]string, 0, len(fields))
	for _, field := range fields {
		if !safeField(field) || m.searchKind(field) == unknownSearchKind {
			return predicate{}
		}
		clauses = append(clauses, "_exists_:"+queryField(field))
	}
	if len(clauses) == 0 {
		return predicate{}
	}
	return predicate{query: anyOf(clauses...)}
}

func (m Model) numberPredicate(filter logql.NumericLabelFilter) predicate {
	fields := m.metadataFields(filter.Name)
	if len(fields) != 1 || !safeField(fields[0]) || math.IsNaN(filter.Value) || math.Abs(filter.Value) > 1<<52 {
		return m.existsPredicate(filter.Name)
	}
	if kind := m.searchKind(fields[0]); kind != integerSearch && kind != decimalSearch {
		return m.existsPredicate(filter.Name)
	}
	name := queryField(fields[0])
	number := func(value float64) string { return strconv.Quote(strconv.FormatFloat(value, 'f', -1, 64)) }
	// an integer field indexes 1.5 as 1 and a float field rounds, while the row
	// shows the original number: the row query is wider by one.
	low, high := number(filter.Value-1), number(filter.Value+1)
	value := number(filter.Value)
	result := predicate{exact: true}
	switch filter.Op {
	case logql.CmpEqual:
		result.query = fmt.Sprintf("%s:[%s TO %s]", name, low, high)
		result.count = fmt.Sprintf("%s:[%s TO %s]", name, value, value)
	case logql.CmpNotEqual:
		result.query = "_exists_:" + name
		result.count = fmt.Sprintf("_exists_:%s AND NOT %s:[%s TO %s]", name, name, value, value)
	case logql.CmpGreater, logql.CmpGreaterEqual:
		result.query = fmt.Sprintf("%s:[%s TO *]", name, low)
		result.count = fmt.Sprintf("%s:[%s TO *]", name, value)
		if filter.Op == logql.CmpGreater {
			result.count = fmt.Sprintf("%s:{%s TO *]", name, value)
		}
	case logql.CmpLess, logql.CmpLessEqual:
		result.query = fmt.Sprintf("%s:[* TO %s]", name, high)
		result.count = fmt.Sprintf("%s:[* TO %s]", name, value)
		if filter.Op == logql.CmpLess {
			result.count = fmt.Sprintf("%s:[* TO %s}", name, value)
		}
	default:
		return predicate{}
	}
	return result
}

// the bounds of a needle: a shorter one selects too much to help, a longer one
// only makes the expression bigger.
const (
	minNeedle = 3
	maxNeedle = 40
)

// linePredicate narrows a positive line filter. Graylog analyses the message
// into terms, and a run of ASCII letters and digits never spans two of them, so
// a message holding the text holds a term that contains its longest run. The
// analyser cuts terms at 255 characters; a message with such a term is kept
// for the row check.
func linePredicate(stage *logql.LineFilterStage) predicate {
	var needles []string
	for _, value := range stage.Values {
		var found []string
		switch stage.Op {
		case logql.LineContains:
			found = textNeedles(value)
		case logql.LineMatches:
			expr, err := syntax.Parse(value, syntax.Perl)
			if err != nil {
				return predicate{}
			}
			found = regexNeedles(expr.Simplify())
		}
		if len(found) == 0 || len(needles)+len(found) > 20 {
			return predicate{}
		}
		needles = append(needles, found...)
	}
	if len(needles) == 0 {
		return predicate{}
	}
	slices.Sort(needles)
	needles = slices.Compact(needles)
	clauses := make([]string, 0, len(needles)+1)
	for _, needle := range needles {
		var term strings.Builder
		for _, char := range needle {
			if char == 's' {
				// (?i)s also matches the long s, which the analyser keeps.
				term.WriteString("[sSſ]")
			} else if unicode.IsLetter(char) {
				fmt.Fprintf(&term, "[%c%c]", unicode.ToLower(char), unicode.ToUpper(char))
			} else {
				term.WriteRune(char)
			}
		}
		clauses = append(clauses, "message:/.*"+term.String()+".*/")
	}
	return predicate{query: anyOf(append(clauses, "message:/.{255}/")...)}
}

// keepsEveryLine reports a filter that no line fails. Grafana's query builder
// adds an empty one to every query it makes.
func keepsEveryLine(stage *logql.LineFilterStage) bool {
	return slices.ContainsFunc(stage.Values, func(value string) bool {
		switch stage.Op {
		case logql.LineContains:
			return value == ""
		case logql.LineMatches:
			expr, err := syntax.Parse(value, syntax.Perl)
			return err == nil && matchesEmpty(expr.Simplify())
		}
		return false
	})
}

// matchesEmpty reports an expression that matches the empty text anywhere.
func matchesEmpty(expr *syntax.Regexp) bool {
	switch expr.Op {
	case syntax.OpEmptyMatch, syntax.OpStar, syntax.OpQuest:
		return true
	case syntax.OpCapture, syntax.OpPlus:
		return matchesEmpty(expr.Sub[0])
	case syntax.OpConcat:
		return !slices.ContainsFunc(expr.Sub, func(sub *syntax.Regexp) bool { return !matchesEmpty(sub) })
	case syntax.OpAlternate:
		return slices.ContainsFunc(expr.Sub, matchesEmpty)
	}
	return false
}

func textNeedles(text string) []string {
	runs := strings.FieldsFunc(text, func(char rune) bool {
		return !(char >= 'a' && char <= 'z') && !(char >= 'A' && char <= 'Z') && !(char >= '0' && char <= '9')
	})
	if len(runs) == 0 {
		return nil
	}
	longest := slices.MaxFunc(runs, func(a, b string) int { return len(a) - len(b) })
	if len(longest) < minNeedle {
		return nil
	}
	return []string{strings.ToLower(longest[:min(len(longest), maxNeedle)])}
}

// regexNeedles returns texts of which every match contains at least one.
func regexNeedles(expr *syntax.Regexp) []string {
	switch expr.Op {
	case syntax.OpLiteral:
		return textNeedles(string(expr.Rune))
	case syntax.OpCapture, syntax.OpPlus:
		return regexNeedles(expr.Sub[0])
	case syntax.OpConcat:
		var best []string
		for _, sub := range expr.Sub {
			found := regexNeedles(sub)
			if len(found) > 0 && (len(best) == 0 || len(found) < len(best) || (len(found) == len(best) && len(found[0]) > len(best[0]))) {
				best = found
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, sub := range expr.Sub {
			found := regexNeedles(sub)
			if len(found) == 0 {
				return nil
			}
			all = append(all, found...)
		}
		return all
	}
	return nil
}
