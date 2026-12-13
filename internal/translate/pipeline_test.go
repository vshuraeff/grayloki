package translate

import (
	"errors"
	"maps"
	"testing"

	"grayloki/internal/lokiapi/wire"
)

func TestResidualFilters(t *testing.T) {
	tests := []struct {
		name  string
		pipe  string
		line  string
		match bool
		error string
	}{
		{"contains or", `|= "OK" or "skip" != "junk"`, "INFO OK response", true, ""},
		{"contains negated", `|= "OK" or "skip" != "junk"`, "INFO OK junk", false, ""},
		{"contains case", `|= "OK"`, "info ok response", false, ""},
		{"regexp or", `|~ "code=[23]00" or "GOOD" !~ "retry=[1-9]"`, "prefix code=300 retry=0", true, ""},
		{"regexp negated", `|~ "code=[23]00" or "GOOD" !~ "retry=[1-9]"`, "GOOD retry=2", false, ""},
		{"detected level and numeric", `| logfmt | detected_level="info" and status >= 400`, "status=404", true, ""},
		{"missing numeric", `| logfmt | status != 400`, "foo=bar", false, ""},
		{"bad numeric", `| logfmt | status >= 400`, "status=invalid", true, "LabelFilterErr"},
		{"drop numeric error", `| logfmt | status >= 400 | __error__=""`, "status=invalid", false, "LabelFilterErr"},
		{"duration and bytes", `| logfmt | duration >= 100ms and size > 2kB`, "duration=125ms size=2KiB", true, ""},
		{"SI vs IEC", `| logfmt | size > 2KiB`, "size=2kB", false, ""},
		{"missing string", `| logfmt | optional=""`, "foo=bar", true, ""},
		{"string regular expressions anchored", `| logfmt | status=~"40"`, "status=404", false, ""},
		{"label filter or", `| logfmt | status=200 or status=404`, "status=404", true, ""},
		{"invalid JSON kept", `| json`, "not json", true, "JSONParserErr"},
		{"invalid logfmt kept", `| logfmt --strict`, `status=="oops"`, true, "LogfmtParserErr"},
		{"non-strict recovers", `| logfmt | status="200"`, `ba"d=1 status=200`, true, ""},
		{"unterminated quote takes the rest", `| logfmt | status=""`, `bad="unterminated status=200`, true, ""},
		{"last duplicate wins in an expression", `| logfmt x="a" | x="2"`, `a=1 a=2`, true, ""},
		{"JSON expression before an error", `| json x="a", y="b[1].c" | x="1" | y="2"`, `{"a":1,"b":[0,{"c":2}],`, true, ""},
		{"JSON expression past an error", `| json x="b" | x=""`, `{"a":1,,"b":2}`, true, ""},
		{"first duplicate of a JSON expression", `| json x="a" | x="1"`, `{"a":1,"a":2}`, true, ""},
		{"JSON expression over a number", `| json x="a" | __error__="JSONParserErr" | drop __error__`, "12", true, ""},
		{"fields before a JSON error stay", `| json | a="1"`, `{"a":1,`, true, "JSONParserErr"},
		{"decolorize", `| decolorize |= "a red b"`, "a \x1b[31mred\x1b[0m b", true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, matched := runPipeline(t, tt.pipe, tt.line, nil)
			if matched != tt.match || result.Label(errorLabel) != tt.error {
				t.Fatalf("matched=%v error=%q entry=%+v", matched, result.Label(errorLabel), result)
			}
			if tt.error != "" && result.Label(errorDetailsLabel) == "" {
				t.Fatal("expected error details")
			}
		})
	}
}

func TestLabelFiltersAfterParserErrors(t *testing.T) {
	const parserError = "JSONParserErr"
	for _, tt := range []struct {
		name     string
		pipeline string
		line     string
		metadata wire.Labels
		match    bool
		errName  string
	}{
		{"missing number", `| json | x > 1`, "not json", nil, false, parserError},
		{"valid number misses", `| json | x > 1`, "not json", wire.Labels{"x": "0"}, false, parserError},
		{"valid number matches", `| json | x > 1`, "not json", wire.Labels{"x": "2"}, true, parserError},
		{"bad number preserves error", `| json | x > 1`, "not json", wire.Labels{"x": "bad"}, true, parserError},
		{"valid duration misses", `| json | duration > 1s`, "not json", wire.Labels{"duration": "500ms"}, false, parserError},
		{"bad byte value preserves error", `| json | size > 1KB`, "not json", wire.Labels{"size": "bad"}, true, parserError},
		{"missing string matches empty", `| json | y = ""`, "not json", nil, true, parserError},
		{"non-strict logfmt missing string", `| logfmt | y = "z"`, `bad=="invalid"`, nil, false, ""},
		{"strict logfmt missing string", `| logfmt --strict | y = "z"`, `bad=="invalid"`, nil, false, "LogfmtParserErr"},
		{"strict logfmt present string", `| logfmt --strict | y = "z"`, `y=z bad=="invalid"`, nil, true, "LogfmtParserErr"},
		{"explicit error filter", `| json | __error__ = ""`, "not json", nil, false, parserError},
		{"typed error filter", `| json | __error__ > 1`, "not json", nil, false, parserError},
		{"string error details filter", `| json | __error_details__ = ""`, "not json", nil, true, parserError},
		{"typed error details filter", `| json | __error_details__ > 1`, "not json", nil, false, parserError},
		{"typed formatted details filter", `| json | label_format __error_details__="5" | __error_details__ > 1`, "not json", nil, true, parserError},
		{"AND evaluates the right filter", `| logfmt | (missing = "x" and bad > 1) or __error__ = "LabelFilterErr"`, "bad=nope", nil, true, "LabelFilterErr"},
		{"OR short-circuits a match", `| logfmt | y = "z" or bad > 1`, "y=z bad=nope", nil, true, ""},
		{"boolean filter tests error and value", `| json | (__error__ = "" or x > 1) and __error__ != ""`, "not json", wire.Labels{"x": "2"}, true, parserError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			entry, matched := runPipeline(t, tt.pipeline, tt.line, tt.metadata)
			if matched != tt.match || entry.Label(errorLabel) != tt.errName {
				t.Fatalf("matched = %v and error = %q, want %v and %q", matched, entry.Label(errorLabel), tt.match, tt.errName)
			}
		})
	}
}

func TestResidualExtraction(t *testing.T) {
	tests := []struct {
		name     string
		pipe     string
		line     string
		expected wire.Labels
	}{
		{"JSON nested and duplicate", `| json`, `{"host":"nested","d":{"n":12,"a":[1],"ok":true},"a-b":"first","a_b":"later","null":null}`,
			wire.Labels{"host_extracted": "nested", "d_n": "12", "d_ok": "true", "a_b": "first"}},
		{"JSON explicit paths", `| json one="items[0].value", special="[\"a.b\"]", missing="none", object="object"`,
			`{"items":[{"value":"ok"}],"a.b":"present","object":{"n":3}}`,
			wire.Labels{"one": "ok", "special": "present", "missing": "", "object": `{"n":3}`}},
		{"logfmt normal", `| logfmt`, `host=parsed msg="one two" hidden empty= flag=yes`,
			wire.Labels{"host_extracted": "parsed", "msg": "one two", "flag": "yes"}},
		{"logfmt empty", `| logfmt --keep-empty`, `bare empty=""`,
			wire.Labels{"bare": "", "empty": ""}},
		{"logfmt aliases", `| logfmt query_status="status", absent="missing"`, `status=200 other=not-selected`,
			wire.Labels{"query_status": "200", "absent": ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, matched := runPipeline(t, tt.pipe, tt.line, nil)
			if !matched || !maps.Equal(entry.Parsed, tt.expected) {
				t.Fatalf("matched=%v parsed=%v, want %v", matched, entry.Parsed, tt.expected)
			}
		})
	}
}

func TestResidualFormattingAndSelection(t *testing.T) {
	entry, matched := runPipeline(t,
		"| logfmt | label_format renamed=status, combined=`{{.service_name}}-{{.trace_id}}` "+
			"| line_format `{{.combined | upper}} {{.renamed}} {{__line__}}` "+
			"| drop trace_id,detected_level=\"info\" | keep service_name,combined,renamed",
		"status=404", wire.Labels{"trace_id": "id7"})
	if !matched || entry.Line != "DB-ID7 404 status=404" {
		t.Fatalf("unexpected line: %+v", entry)
	}
	if !maps.Equal(entry.Labels, wire.Labels{"service_name": "db"}) ||
		!maps.Equal(entry.Parsed, wire.Labels{"renamed": "404", "combined": "db-id7"}) || len(entry.StructuredMetadata) != 0 {
		t.Fatalf("unexpected retained labels: %+v", entry)
	}
	entry, matched = runPipeline(t, `| json | keep service_name | drop __error__`, "wrong", nil)
	if !matched || entry.Label(errorLabel) != "" || entry.Label(errorDetailsLabel) == "" {
		t.Fatalf("drop should clear the error name and keep its details: %+v", entry)
	}
	entry, matched = runPipeline(t, "| line_format `{{index .service_name 99}}`", "original", nil)
	if !matched || entry.Line != "original" || entry.Label(errorLabel) != "TemplateFormatErr" {
		t.Fatalf("expected formatting error with original line: %+v", entry)
	}
}

func TestInvalidPipelineIsQueryError(t *testing.T) {
	for _, pipeline := range []string{
		`| json bad="x[abc]"`,
		`| line_format "{{unknown_function}}"`,
		`| label_format x="a", x="b"`,
	} {
		t.Run(pipeline, func(t *testing.T) {
			selector := parseSelector(t, `{service_name="db"} `+pipeline)
			_, err := (Model{}).Plan(selector)
			var queryErr *QueryError
			if !errors.As(err, &queryErr) {
				t.Fatalf("expected query error, got %v", err)
			}
		})
	}
}

func runPipeline(t *testing.T, pipeline, line string, metadata wire.Labels) (Entry, bool) {
	t.Helper()
	selector := parseSelector(t, `{service_name="db"} `+pipeline)
	plan, err := (Model{}).Plan(selector)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{
		Entry:  wire.Entry{Line: line, StructuredMetadata: metadata},
		Labels: wire.Labels{"service_name": "db", "host": "db-1", "level": "info", "detected_level": "info"},
	}
	matched := plan.Apply(&entry)
	return entry, matched
}
