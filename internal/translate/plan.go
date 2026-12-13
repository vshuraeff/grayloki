package translate

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"grayloki/internal/logql"
)

type QueryError struct {
	Message string
	Cause   error
}

func (e *QueryError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Cause)
	}
	return e.Message
}

func (e *QueryError) Unwrap() error { return e.Cause }

// Plan is the Graylog form of a log selector. Query selects at least every
// matching row and Apply decides each of them. When Exact is set, Count selects
// exactly the matching rows, so an aggregate needs no rows.
type Plan struct {
	Query   string
	Count   string
	Streams []string
	Exact   bool
	Empty   bool
	checks  []entryCheck
	// groupable holds the labels that the pipeline leaves as they are, nil
	// when it changes none.
	groupable map[string]bool
	// rewritten is set when a stage replaces the line and with it the bytes.
	rewritten bool
	// titles holds the stream titles the selector accepts, nil for all.
	titles map[string]bool
}

type entryCheck func(*Entry) bool

// apply evaluates one entry fetched through the plan's query and stream scope.
func (p Plan) Apply(entry *Entry) bool {
	if p.Empty {
		return false
	}
	for _, check := range p.checks {
		if !check(entry) {
			return false
		}
	}
	return true
}

// AcceptsTitle reports whether the selector's stream matchers accept a title.
func (p Plan) AcceptsTitle(title string) bool { return p.titles == nil || p.titles[title] }

// Plan translates selector for the user whose streams and field types m holds.
func (m Model) Plan(selector *logql.LogSelectorExpr) (Plan, error) {
	if selector == nil {
		return Plan{}, &QueryError{Message: "missing log selector"}
	}
	var plan Plan
	total := everyRow
	var streams []logql.Matcher
	for _, matcher := range selector.Matchers {
		if matcher.Name == streamLabel {
			streams = append(streams, matcher)
			continue
		}
		test, err := m.compileNamed(matcher)
		if err != nil {
			return Plan{}, err
		}
		one, err := m.namePredicate(matcher, false)
		if err != nil {
			return Plan{}, err
		}
		total = total.and(one)
		plan.checks = append(plan.checks, func(entry *Entry) bool {
			return test(entry, entry.Labels[matcher.Name])
		})
	}
	if err := m.scopeStreams(&plan, streams); err != nil {
		return Plan{}, err
	}
	// a parser or label stage changes what a later label filter reads, except
	// for the labels that every entry has; a format stage changes what a later
	// line filter reads; a typed filter, a parser and a format may set
	// __error__, which fails a metric unless it is dropped.
	lineIntact, errorFree, failing := true, true, false
	relabel := func(names ...string) {
		if plan.groupable == nil {
			plan.groupable = map[string]bool{"service_name": true, "host": true, "level": true, detectedLevel: true}
		}
		for _, name := range names {
			delete(plan.groupable, name)
		}
	}
	for _, stage := range selector.Pipeline {
		check, err := m.compileStage(stage)
		if err != nil {
			return Plan{}, err
		}
		plan.checks = append(plan.checks, check)
		one := predicate{}
		switch stage := stage.(type) {
		case *logql.LineFilterStage:
			if keepsEveryLine(stage) {
				one = everyRow
			} else if lineIntact && !m.RowLineFilters {
				one = linePredicate(stage)
			}
		case *logql.LabelFilterStage:
			if namesError(stage.Filter) {
				if matcher, ok := stage.Filter.(logql.StringLabelFilter); ok && plan.groupable == nil && errorFree {
					test, err := compileMatcher(matcher.Matcher, false)
					if err != nil {
						return Plan{}, err
					}
					one = constant(test(""))
				}
			} else if plan.groupable == nil || readsOnly(stage.Filter, plan.groupable) {
				if one, err = m.labelFilterPredicate(stage.Filter); err != nil {
					return Plan{}, err
				}
			}
			errorFree = errorFree && onlyStrings(stage.Filter)
		case *logql.DropStage:
			one = everyRow
			for _, item := range stage.Items {
				switch {
				case item.Name == errorLabel && item.Match == nil:
					errorFree, failing = true, false
				case item.Name != errorLabel && item.Name != errorDetailsLabel:
					relabel(item.Name)
				}
			}
		case *logql.DecolorizeStage:
			one, lineIntact = everyRow, false
			plan.rewritten = true
		case *logql.LineFormatStage:
			one, lineIntact, errorFree, failing = everyRow, false, false, true
			plan.rewritten = true
		case *logql.JSONStage, *logql.LogfmtStage:
			one, errorFree, failing = everyRow, false, true
			relabel()
		case *logql.LabelFormatStage:
			one, errorFree, failing = everyRow, false, true
			for _, format := range stage.Formats {
				relabel(format.Name)
				if format.Rename {
					relabel(format.Value)
				}
			}
		default:
			plan.groupable = map[string]bool{}
		}
		total = total.and(one)
	}
	plan.Empty = plan.Empty || total.none
	plan.Exact = total.exact && !failing
	plan.Query, plan.Count = cmp.Or(total.query, "*"), cmp.Or(total.count, "*")
	return plan, nil
}

func namesError(filter logql.LabelFilter) bool {
	switch filter := filter.(type) {
	case logql.StringLabelFilter:
		return filter.Matcher.Name == errorLabel || filter.Matcher.Name == errorDetailsLabel
	case *logql.BinaryLabelFilter:
		return namesError(filter.Left) || namesError(filter.Right)
	}
	return false
}

func onlyStrings(filter logql.LabelFilter) bool {
	switch filter := filter.(type) {
	case logql.StringLabelFilter:
		return true
	case *logql.BinaryLabelFilter:
		return onlyStrings(filter.Left) && onlyStrings(filter.Right)
	}
	return false
}

// readsOnly reports a filter that reads no label but names.
func readsOnly(filter logql.LabelFilter, names map[string]bool) bool {
	switch filter := filter.(type) {
	case logql.StringLabelFilter:
		return names[filter.Matcher.Name]
	case *logql.BinaryLabelFilter:
		return readsOnly(filter.Left, names) && readsOnly(filter.Right, names)
	}
	return false
}

// scopeStreams resolves the stream matchers to the readable streams they
// accept. Graylog searches its event streams only when they are named, so a
// pattern does not pull them in either.
func (m Model) scopeStreams(plan *Plan, matchers []logql.Matcher) error {
	if len(matchers) == 0 {
		return nil
	}
	tests := make([]func(string) bool, len(matchers))
	named := false
	for i, matcher := range matchers {
		test, err := compileMatcher(matcher, false)
		if err != nil {
			return err
		}
		tests[i] = test
		named = named || matcher.Type == logql.MatchEqual
	}
	plan.titles = make(map[string]bool)
	for _, stream := range m.Streams {
		if stream.ID == "" || stream.Title == "" || (stream.Events() && !named) {
			continue
		}
		if !slices.ContainsFunc(tests, func(test func(string) bool) bool { return !test(stream.Title) }) {
			plan.Streams = append(plan.Streams, stream.ID)
			plan.titles[stream.Title] = true
		}
	}
	slices.Sort(plan.Streams)
	plan.Streams = slices.Compact(plan.Streams)
	plan.Empty = plan.Empty || len(plan.Streams) == 0
	return nil
}

// labelField resolves a stream label to its Graylog field. label is false for a
// name that no entry carries as a stream label; field is empty when several
// configured fields share the name.
func (m Model) labelField(name string) (field string, label bool) {
	switch name {
	case serviceName:
		return m.serviceField(), true
	case "host":
		return "source", true
	}
	if reservedLabel(name) {
		return "", false
	}
	for _, configured := range m.LabelFields {
		if SanitizeLabelName(configured) != name {
			continue
		}
		if label && configured != field {
			return "", true
		}
		field, label = configured, true
	}
	return field, label
}

// metadataFields lists the fields that can show up under a structured metadata
// name. It is empty when that cannot be told from the field list.
func (m Model) metadataFields(name string) []string {
	if name == messageID {
		return []string{"gl2_message_id"}
	}
	// name_2 may be the second field of a row that sanitizes to name.
	if base, number, ok := cutLast(name, "_"); ok {
		if _, err := strconv.Atoi(number); err == nil && len(m.metadataFields(base)) > 1 {
			return nil
		}
	}
	var fields []string
	for _, info := range m.FieldTypes {
		if m.metadataField(info.Name) && m.metadataName(info.Name) == name && !slices.Contains(fields, info.Name) {
			fields = append(fields, info.Name)
		}
	}
	return fields
}

func cutLast(text, sep string) (string, string, bool) {
	i := strings.LastIndex(text, sep)
	if i <= 0 {
		return "", "", false
	}
	return text[:i], text[i+len(sep):], true
}

// namedTest is a matcher on an entry value. A field that holds a list passes a
// positive matcher when its text or any element does, and a negative one when
// all of them do, as Graylog searches it.
type namedTest func(entry *Entry, value string) bool

func (m Model) compileNamed(matcher logql.Matcher) (namedTest, error) {
	field, _ := m.labelField(matcher.Name)
	test, err := compileMatcher(matcher, field == "source")
	if err != nil {
		return nil, err
	}
	negative := matcher.Type == logql.MatchNotEqual || matcher.Type == logql.MatchNotRegexp
	return func(entry *Entry, value string) bool {
		elements := entry.listed(matcher.Name)
		if len(elements) == 0 {
			return test(value)
		}
		if negative {
			return test(value) && !slices.ContainsFunc(elements, func(element string) bool { return !test(element) })
		}
		return test(value) || slices.ContainsFunc(elements, test)
	}, nil
}

func compileMatcher(m logql.Matcher, fold bool) (func(string) bool, error) {
	switch m.Type {
	case logql.MatchEqual, logql.MatchNotEqual:
		want := m.Value
		if fold {
			want = foldSource(want)
		}
		return func(value string) bool { return (value == want) == (m.Type == logql.MatchEqual) }, nil
	case logql.MatchRegexp, logql.MatchNotRegexp:
		flags := "s"
		if fold {
			flags = "is"
		}
		pattern, err := regexp.Compile("^(?" + flags + ":" + m.Value + ")$")
		if err != nil {
			return nil, &QueryError{Message: "invalid label regular expression", Cause: err}
		}
		return func(value string) bool { return pattern.MatchString(value) == (m.Type == logql.MatchRegexp) }, nil
	default:
		return nil, &QueryError{Message: "unsupported label matcher " + string(m.Type)}
	}
}
