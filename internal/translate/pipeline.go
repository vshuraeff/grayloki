package translate

import (
	"cmp"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"grayloki/internal/logql"
	"grayloki/internal/lokiapi/wire"
)

const (
	errorLabel        = "__error__"
	errorDetailsLabel = "__error_details__"
)

func (m Model) compileStage(stage logql.Stage) (entryCheck, error) {
	switch stage := stage.(type) {
	case *logql.LineFilterStage:
		return compileLineFilter(stage)
	case *logql.JSONStage:
		return compileJSON(stage)
	case *logql.LogfmtStage:
		return compileLogfmt(stage), nil
	case *logql.LabelFilterStage:
		return m.compileLabelFilter(stage.Filter)
	case *logql.DropStage:
		return compileLabelSelection(stage.Items, false)
	case *logql.KeepStage:
		return compileLabelSelection(stage.Items, true)
	case *logql.LineFormatStage:
		return compileLineFormat(stage.Template)
	case *logql.LabelFormatStage:
		return compileLabelFormat(stage.Formats)
	case *logql.DecolorizeStage:
		return func(entry *Entry) bool {
			entry.setLine(ansiSequence.ReplaceAllString(entry.Line, ""))
			return true
		}, nil
	default:
		return nil, &QueryError{Message: fmt.Sprintf("unsupported pipeline stage %T", stage)}
	}
}

// ansiSequence is the expression Loki's decolorize stage removes.
var ansiSequence = regexp.MustCompile("[\u001B\u009B][[\\]()#;?]*(?:(?:(?:[a-zA-Z\\d]*(?:;[a-zA-Z\\d]*)*)?\u0007)|(?:(?:\\d{1,4}(?:;\\d{0,4})*)?[\\dA-PRZcf-ntqry=><~]))")

func compileLineFilter(stage *logql.LineFilterStage) (entryCheck, error) {
	var tests []func(string) bool
	negate := stage.Op == logql.LineNotContains || stage.Op == logql.LineNotMatches
	for _, value := range stage.Values {
		switch stage.Op {
		case logql.LineContains, logql.LineNotContains:
			tests = append(tests, func(line string) bool { return strings.Contains(line, value) })
		case logql.LineMatches, logql.LineNotMatches:
			pattern, err := regexp.Compile(value)
			if err != nil {
				return nil, &QueryError{Message: "invalid line regular expression", Cause: err}
			}
			tests = append(tests, pattern.MatchString)
		default:
			return nil, &QueryError{Message: "unsupported line filter " + string(stage.Op)}
		}
	}
	return func(entry *Entry) bool {
		return slices.ContainsFunc(tests, func(test func(string) bool) bool {
			return test(entry.Line)
		}) != negate
	}, nil
}

func (m Model) compileLabelFilter(filter logql.LabelFilter) (entryCheck, error) {
	switch filter := filter.(type) {
	case logql.StringLabelFilter:
		test, err := m.compileNamed(filter.Matcher)
		if err != nil {
			return nil, err
		}
		return func(entry *Entry) bool {
			name := filter.Matcher.Name
			if name == errorLabel {
				return test(entry, entry.Label(name))
			}
			value, _ := entry.lookupFilterLabel(name)
			return test(entry, value)
		}, nil
	case logql.NumericLabelFilter:
		parse := func(value string) (float64, error) { return strconv.ParseFloat(value, 64) }
		return compareLabel(filter.Name, filter.Op, filter.Value, parse), nil
	case logql.DurationLabelFilter:
		return compareLabel(filter.Name, filter.Op, filter.Value, time.ParseDuration), nil
	case logql.BytesLabelFilter:
		return compareLabel(filter.Name, filter.Op, filter.Value, parseBytes), nil
	case *logql.BinaryLabelFilter:
		left, err := m.compileLabelFilter(filter.Left)
		if err != nil {
			return nil, err
		}
		right, err := m.compileLabelFilter(filter.Right)
		if err != nil {
			return nil, err
		}
		return func(entry *Entry) bool {
			leftMatches := left(entry)
			if filter.Or {
				return leftMatches || right(entry)
			}
			// an AND evaluates both sides, including any conversion error on the right.
			return right(entry) && leftMatches
		}, nil
	default:
		return nil, &QueryError{Message: fmt.Sprintf("unsupported label filter %T", filter)}
	}
}

// compareLabel tests a typed filter. A list passes when one of its items does,
// and != when all of them do, as Graylog searches it.
func compareLabel[T cmp.Ordered](name string, op logql.CmpOp, want T, parse func(string) (T, error)) entryCheck {
	test := func(got T) bool {
		switch op {
		case logql.CmpEqual:
			return got == want
		case logql.CmpNotEqual:
			return got != want
		case logql.CmpGreater:
			return got > want
		case logql.CmpGreaterEqual:
			return got >= want
		case logql.CmpLess:
			return got < want
		case logql.CmpLessEqual:
			return got <= want
		}
		return false
	}
	return func(entry *Entry) bool {
		raw, exists := entry.lookupFilterLabel(name)
		if !exists {
			return false
		}
		values := entry.listed(name)
		if len(values) == 0 {
			values = []string{raw}
		}
		passed := 0
		for _, value := range values {
			got, err := parse(value)
			if err != nil {
				if entry.Label(errorLabel) == "" {
					entry.setError("LabelFilterErr", err)
				}
				return true
			}
			if test(got) {
				passed++
			}
		}
		return passed == len(values) || (passed > 0 && op != logql.CmpNotEqual)
	}
}

func (e *Entry) lookupFilterLabel(name string) (string, bool) {
	// loki stores generated errors separately from ordinary labels.
	if name == errorLabel || (name == errorDetailsLabel && e.generatedErrorDetails) {
		return "", false
	}
	value, category := e.lookup(name)
	return value, category != nil
}

func parseBytes(text string) (uint64, error) {
	text = strings.TrimSpace(text)
	end := strings.IndexFunc(text, func(char rune) bool {
		return (char < '0' || char > '9') && char != '.' && char != ','
	})
	if end < 0 {
		end = len(text)
	}
	number := strings.ReplaceAll(text[:end], ",", "")
	suffix := strings.ToLower(strings.TrimSpace(text[end:]))
	var factor uint64 = 1
	unit := strings.TrimSuffix(suffix, "b")
	if unit != "" {
		power := strings.IndexByte("kmgtpe", unit[0]) + 1
		binary := len(unit) == 2 && unit[1] == 'i'
		if power == 0 || (len(unit) != 1 && !binary) {
			return 0, fmt.Errorf("unhandled size name: %s", suffix)
		}
		if binary {
			factor <<= 10 * power
		} else {
			for range power {
				factor *= 1000
			}
		}
	}
	if whole, err := strconv.ParseUint(number, 10, 64); err == nil && whole <= math.MaxUint64/factor {
		return whole * factor, nil
	}
	value, err := strconv.ParseFloat(number, 64)
	if err != nil {
		return 0, err
	}
	scaled := value * float64(factor)
	if scaled >= math.MaxUint64 {
		return 0, fmt.Errorf("byte size is out of range")
	}
	return uint64(scaled), nil
}

type labelSelection struct {
	name string
	test func(string) bool
}

func compileLabelSelection(items []logql.NamedMatcher, keep bool) (entryCheck, error) {
	selected := make([]labelSelection, 0, len(items))
	for _, item := range items {
		if item.Match == nil {
			selected = append(selected, labelSelection{name: item.Name})
			continue
		}
		test, err := compileMatcher(*item.Match, false)
		if err != nil {
			return nil, err
		}
		selected = append(selected, labelSelection{name: item.Match.Name, test: test})
	}
	return func(entry *Entry) bool {
		if keep {
			for _, labels := range []wire.Labels{entry.Labels, entry.StructuredMetadata, entry.Parsed} {
				for name, value := range labels {
					if name == errorLabel || name == errorDetailsLabel || name == "__preserve_error__" {
						continue
					}
					if !slices.ContainsFunc(selected, func(item labelSelection) bool {
						return item.name == name && (item.test == nil || item.test(value))
					}) {
						delete(labels, name)
						delete(entry.elements, name)
					}
				}
			}
		} else {
			for _, item := range selected {
				if item.test == nil || item.test(entry.Label(item.name)) {
					entry.deleteLabel(item.name)
				}
			}
		}
		return true
	}, nil
}

func (e *Entry) deleteLabel(name string) {
	delete(e.Labels, name)
	delete(e.StructuredMetadata, name)
	delete(e.Parsed, name)
	delete(e.elements, name)
}

func (e *Entry) setParsed(name, value string) {
	if e.Parsed == nil {
		e.Parsed = make(wire.Labels)
	}
	e.Parsed[name] = value
	if name == errorDetailsLabel {
		e.generatedErrorDetails = false
	}
}

func (e *Entry) extract(name, value string) {
	if name == "" || name == errorLabel || name == errorDetailsLabel {
		return
	}
	if _, exists := e.Labels[name]; exists {
		name += "_extracted"
	} else if _, exists := e.StructuredMetadata[name]; exists {
		name += "_extracted"
	}
	if _, exists := e.Parsed[name]; !exists {
		e.setParsed(name, value)
	}
}

func (e *Entry) setError(kind string, err error) {
	e.setParsed(errorLabel, kind)
	if err != nil {
		e.Parsed[errorDetailsLabel] = err.Error()
		e.generatedErrorDetails = true
	}
}
