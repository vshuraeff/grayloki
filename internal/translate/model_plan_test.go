package translate

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"grayloki/internal/graylog"
	"grayloki/internal/logql"
	"grayloki/internal/lokiapi/wire"
)

func TestEntryFromLab(t *testing.T) {
	fixture, err := os.ReadFile("testdata/graylog-dualstream.json")
	if err != nil {
		t.Fatal(err)
	}
	var response graylog.TabularResponse
	if err := json.Unmarshal(fixture, &response); err != nil {
		t.Fatal(err)
	}
	model := Model{ServiceField: "service", LabelFields: []string{"facility"}}
	got, err := model.Entry(response, response.Datarows[0])
	if err != nil {
		t.Fatal(err)
	}
	wantLabels := wire.Labels{"service_name": "web", "host": "web-1", "facility": "app", "level": "error", "detected_level": "error"}
	wantFields := wire.Labels{"graylog_streams": "app", "graylog_message_id": "fixture-dualstream-message"}
	wantStamp := time.Date(2026, 12, 10, 12, 11, 28, 0, time.UTC).UnixNano()
	if !reflect.DeepEqual(got.Labels, wantLabels) || !reflect.DeepEqual(got.StructuredMetadata, wantFields) {
		t.Fatalf("labels = %v, metadata = %v", got.Labels, got.StructuredMetadata)
	}
	if got.Line != "DUALSTREAM probe error" || got.TimestampNanos != wantStamp || got.AccountedBytes != 180 ||
		!slices.Equal(got.StreamTitles, []string{"app"}) {
		t.Fatalf("unexpected entry = %+v", got)
	}
}

func TestGraylogMissingFieldPlaceholder(t *testing.T) {
	model := Model{LabelFields: []string{"u9_present"}}
	response := graylog.TabularResponse{Schema: []graylog.Column{
		{Field: "timestamp"}, {Field: "message"}, {Field: "u9_present"}, {Field: "trace_id"},
	}}
	// graylog 7.2.3 returned "-" for the missing field and "present" for the review row.
	for _, tt := range []struct {
		cell any
		want string
	}{
		{"-", ""}, {nil, ""}, {"present", "present"},
	} {
		entry, err := model.Entry(response, []any{"2026-12-10T13:23:00.000Z", "-", tt.cell, tt.cell})
		if err != nil {
			t.Fatal(err)
		}
		if entry.Line != "-" || entry.Labels["u9_present"] != tt.want || entry.StructuredMetadata["trace_id"] != tt.want {
			t.Fatalf("unexpected translation of %q: %+v", tt.cell, entry)
		}
		if tt.want == "" {
			if _, ok := entry.Labels["u9_present"]; ok {
				t.Fatal("missing cell became a stream label")
			}
			if _, ok := entry.StructuredMetadata["trace_id"]; ok {
				t.Fatal("missing cell became structured metadata")
			}
		}
		for _, matcher := range []struct {
			op   logql.MatchType
			term string
			want bool
		}{
			{logql.MatchEqual, "", tt.want == ""},
			{logql.MatchEqual, "-", false},
			{logql.MatchNotEqual, "-", true},
			{logql.MatchRegexp, ".+", tt.want != ""},
		} {
			selector := &logql.LogSelectorExpr{Matchers: []logql.Matcher{{Name: "u9_present", Type: matcher.op, Value: matcher.term}}}
			plan, err := model.Plan(selector)
			if err != nil || plan.Apply(&entry) != matcher.want {
				t.Fatalf("wrong result for cell %q and matcher %s%q: %v", tt.cell, matcher.op, matcher.term, err)
			}
		}
	}
}

func TestRowLabelPrecedence(t *testing.T) {
	schema := []graylog.Column{
		{Field: "timestamp"}, {Field: "message"}, {Field: "source"}, {Field: "tag-name"},
		{Field: "tag_name"}, {Field: "tag.name"}, {Field: "1.bad"}, {Field: "gl2_hidden"}, {Field: "full_message"},
	}
	model := Model{LabelFields: []string{"tag-name", "tag_name"}}
	rows := []struct {
		first any
		want  string
	}{
		{"first", "first"},
		{nil, "second"},
		{"", "second"},
	}
	for _, tt := range rows {
		entry, err := model.Entry(graylog.TabularResponse{Schema: schema},
			[]any{"2026-12-10T12:00:00.001Z", "hello", "db-1", tt.first, "second", "other", true, "hidden", "stack\ntrace"})
		if err != nil {
			t.Fatal(err)
		}
		if entry.Labels["tag_name"] != tt.want || entry.Labels["level"] != "unknown" ||
			!reflect.DeepEqual(entry.StructuredMetadata, wire.Labels{"_1_bad": "true", "tag_name_extracted": "other", "full_message": "stack\ntrace"}) {
			t.Fatalf("unexpected labels/metadata for %v: %+v", tt.first, entry)
		}
	}
}

func TestLevelNames(t *testing.T) {
	rules := map[string]string{
		"0": "critical", "1": "critical", "2": "critical", "3": "error", "4": "warn",
		"5": "info", "6": "info", "7": "debug", "": "unknown", "8": "unknown", "bad": "unknown",
		"Error": "error", "WARNING": "warn", "emerg": "critical", "notice": "info", "trace": "trace",
	}
	for value, want := range rules {
		t.Run(value, func(t *testing.T) {
			if got := levelName(value); got != want {
				t.Fatalf("level %q: got %q want %q", value, got, want)
			}
		})
	}
}

func TestSearchProjection(t *testing.T) {
	model := Model{ServiceField: "service", LabelFields: []string{"facility", "source"}, FieldTypes: []graylog.FieldType{
		keyword("trace_id"), keyword("facility"), keyword("gl2_remote_ip"), keyword("full_message"),
	}}
	want := []string{"timestamp", "message", "source", "level", "streams", "gl2_message_id", "gl2_accounted_message_size", "service", "facility", "full_message", "trace_id"}
	if got := model.Fields(); !slices.Equal(got, want) {
		t.Fatalf("fields = %q, want %q", got, want)
	}
}

func TestPushdownAndResidualAtMissingLabels(t *testing.T) {
	model := Model{
		LabelFields: []string{"facility", "tag-name", "tag_name", "opaque"},
		FieldTypes:  []graylog.FieldType{keyword("facility"), keyword("tag-name"), keyword("tag_name"), typed("level", "long")},
	}
	const (
		has  = `_exists_:facility AND NOT (facility:"-" AND NOT facility:{"-" TO *] AND NOT facility:[* TO "-"})`
		none = `((*:* AND NOT _exists_:facility) OR (facility:"-" AND NOT facility:{"-" TO *] AND NOT facility:[* TO "-"}))`
	)
	tests := []struct {
		name    string
		op      logql.MatchType
		value   string
		query   string
		exact   bool
		missing bool
		good    string
		match   bool
	}{
		// source is indexed and shown in lower case.
		{"host", logql.MatchEqual, "DB-1", `source:"db-1"`, true, false, "db-1", true},
		{"host", logql.MatchNotEqual, "db-1", `NOT source:"db-1"`, true, true, "db-1", false},
		{"host", logql.MatchRegexp, "DB-.*", `source:db\-*`, true, false, "db-1", true},
		{"host", logql.MatchRegexp, ".+", `_exists_:source AND NOT (source:"-" AND NOT source:{"-" TO *] AND NOT source:[* TO "-"})`, true, false, "db-1", true},
		{"facility", logql.MatchEqual, "audit", `facility:"audit"`, true, false, "audit", true},
		{"facility", logql.MatchNotEqual, "audit", `NOT facility:"audit"`, true, true, "audit", false},
		{"facility", logql.MatchEqual, "", none, true, true, "audit", false},
		{"facility", logql.MatchNotEqual, "", has, true, false, "audit", true},
		{"facility", logql.MatchRegexp, "au.*", "facility:au*", true, false, "audit", true},
		{"facility", logql.MatchRegexp, "au.*|", `(facility:au* OR (*:* AND NOT _exists_:facility) OR (facility:"-" AND NOT facility:{"-" TO *] AND NOT facility:[* TO "-"}))`, true, true, "audit", true},
		{"facility", logql.MatchRegexp, "audit|app", `(facility:"audit" OR facility:"app")`, true, false, "audit", true},
		{"facility", logql.MatchRegexp, "^(audit|auth)$", `(facility:"audit" OR facility:"auth")`, true, false, "audit", true},
		{"facility", logql.MatchNotRegexp, "audit|app", `NOT (facility:"audit" OR facility:"app")`, true, true, "audit", false},
		{"facility", logql.MatchRegexp, "(?i)audit", "_exists_:facility", false, false, "AUDIT", true},
		{"facility", logql.MatchRegexp, ".*dit", "_exists_:facility", false, false, "audit", true},
		{"facility", logql.MatchRegexp, "a<.*", "_exists_:facility", false, false, "a<b", true},
		{"facility", logql.MatchEqual, "a\nb", "_exists_:facility", false, false, "a\nb", true},
		{"facility", logql.MatchEqual, `["a"]`, "_exists_:facility", false, false, `["a"]`, true},
		{"facility", logql.MatchRegexp, ".+", has, true, false, "audit", true},
		{"facility", logql.MatchNotRegexp, ".+", none, true, true, "audit", false},
		{"facility", logql.MatchRegexp, "(?:.){0,}", "*", true, true, "audit", true},
		{"opaque", logql.MatchRegexp, "(.*?)", "*", true, true, "audit", true},
		{"opaque", logql.MatchNotEqual, "x", "*", false, true, "x", false},
		{"facility", logql.MatchNotEqual, "-", "*", true, true, "audit", true},
		{"facility", logql.MatchRegexp, "(?-s:.*)", "*", false, true, "audit", true},
		// two configured fields share the label: only the rows tell.
		{"tag_name", logql.MatchNotEqual, "x", "*", false, true, "x", false},
		{"facility", logql.MatchEqual, `a"b\c`, `facility:"a\"b\\c"`, true, false, `a"b\c`, true},
		{"level", logql.MatchEqual, "error", "level:3", true, false, "error", true},
		{"detected_level", logql.MatchRegexp, "info|warn", "level:(4 OR 5 OR 6)", true, false, "info", true},
		{"level", logql.MatchNotEqual, "error", "NOT level:3", true, true, "info", true},
		{"level", logql.MatchEqual, "unknown", "NOT level:(0 OR 1 OR 2 OR 3 OR 4 OR 5 OR 6 OR 7)", true, false, "unknown", true},
		{"level", logql.MatchRegexp, ".+", "*", true, false, "info", true},
	}
	for _, tt := range tests {
		t.Run(tt.name+string(tt.op)+tt.value, func(t *testing.T) {
			selector := &logql.LogSelectorExpr{Matchers: []logql.Matcher{{Name: tt.name, Type: tt.op, Value: tt.value}}}
			plan, err := model.Plan(selector)
			if err != nil {
				t.Fatal(err)
			}
			if plan.Query != tt.query || plan.Exact != tt.exact {
				t.Fatalf("plan = %q exact=%v, want %q exact=%v", plan.Query, plan.Exact, tt.query, tt.exact)
			}
			for _, entry := range []Entry{{}, {Labels: wire.Labels{tt.name: ""}}} {
				if plan.Apply(&entry) != tt.missing {
					t.Fatalf("wrong result for missing or empty value: %+v", entry)
				}
			}
			entry := Entry{Labels: wire.Labels{tt.name: tt.good}}
			if plan.Apply(&entry) != tt.match {
				t.Fatalf("wrong result for %q", tt.good)
			}
		})
	}
}

func TestStreamTitleAndSafeConjunction(t *testing.T) {
	model := Model{LabelFields: []string{"facility"}, FieldTypes: []graylog.FieldType{keyword("facility")}}
	model.Streams = []graylog.Stream{{ID: "1", Title: "app"}, {ID: "2", Title: "app-errors"}, {ID: "3", Title: ""},
		{ID: "000000000000000000000002", Title: "app events"}}
	selector := parseSelector(t, `{graylog_stream=~"app.*",graylog_stream!="app-errors",facility="app",host!="db-1"}`)
	plan, err := model.Plan(selector)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Query != `facility:"app" AND NOT source:"db-1"` || !plan.Exact || plan.Empty || !slices.Equal(plan.Streams, []string{"1"}) {
		t.Fatalf("unexpected mixed plan: %+v", plan)
	}
	plan, err = model.Plan(parseSelector(t, `{graylog_stream="audit"}`))
	if err != nil || !plan.Empty || plan.Apply(&Entry{}) {
		t.Fatalf("expected empty plan for unreadable audit, got %+v (%v)", plan, err)
	}
	// graylog's own event streams answer only to their name.
	plan, err = model.Plan(parseSelector(t, `{graylog_stream="app events"}`))
	if err != nil || len(plan.Streams) != 1 || !plan.AcceptsTitle("app events") || plan.AcceptsTitle("app") {
		t.Fatalf("unexpected plan for a named event stream: %+v (%v)", plan, err)
	}
}

func TestUnknownLabelNeedsNoSearch(t *testing.T) {
	for query, empty := range map[string]bool{`{nope="x"}`: true, `{nope=~".+"}`: true, `{facility="a",nope!="x"}`: false} {
		plan, err := (Model{LabelFields: []string{"facility"}}).Plan(parseSelector(t, query))
		if err != nil || plan.Empty != empty {
			t.Fatalf("%s: empty=%v, want %v (%v)", query, plan.Empty, empty, err)
		}
	}
}

func TestMissingServiceIsLokisUnknownService(t *testing.T) {
	model := Model{ServiceField: "service", FieldTypes: []graylog.FieldType{keyword("service"), typed("level", "long")}}
	response := graylog.TabularResponse{Schema: []graylog.Column{{Field: "timestamp"}, {Field: "message"}, {Field: "service"}}}
	entry, err := model.Entry(response, []any{"2026-12-10T12:00:00Z", "m", "-"})
	if err != nil || entry.Labels["service_name"] != "unknown_service" {
		t.Fatalf("labels = %v (%v)", entry.Labels, err)
	}
	for selector, want := range map[string]string{
		`{level=~".+",service_name="unknown_service"}`:      `(service:"unknown_service" OR (*:* AND NOT _exists_:service) OR (service:"-" AND NOT service:{"-" TO *] AND NOT service:[* TO "-"}))`,
		`{level=~".+",service_name=~"web|unknown_service"}`: `(service:"web" OR service:"unknown_service" OR (*:* AND NOT _exists_:service) OR (service:"-" AND NOT service:{"-" TO *] AND NOT service:[* TO "-"}))`,
		`{level=~".+",service_name=~".+"}`:                  "*",
		`{level=~".+",service_name!=""}`:                    "*",
		`{level=~".+",service_name!="web"}`:                 `NOT service:"web"`,
	} {
		plan, err := model.Plan(parseSelector(t, selector))
		if err != nil || plan.Query != want || !plan.Exact || !plan.Apply(&entry) {
			t.Fatalf("%s: %+v (%v), want %s", selector, plan, err, want)
		}
	}
}

func TestPipelinePushdown(t *testing.T) {
	model := Model{ServiceField: "service", FieldTypes: []graylog.FieldType{
		keyword("service"), keyword("trace_id"), typed("status", "long"), typed("ratio", "double"), keyword("user-id"), keyword("user_id"),
		typed("mixed", "compound(long,string)"), typed("level", "long"), keyword("gl2_message_id"),
	}}
	const long = "message:/.{255}/"
	for _, tt := range []struct {
		pipeline, query, count string
		exact                  bool
	}{
		{`| trace_id="t1"`, `trace_id:"t1"`, `trace_id:"t1"`, true},
		{`| trace_id!=""`, `_exists_:trace_id AND NOT (trace_id:"-" AND NOT trace_id:{"-" TO *] AND NOT trace_id:[* TO "-"})`, `_exists_:trace_id AND NOT (trace_id:"-" AND NOT trace_id:{"-" TO *] AND NOT trace_id:[* TO "-"})`, true},
		{`| trace_id="t1" or trace_id="t2"`, `(trace_id:"t1" OR trace_id:"t2")`, `(trace_id:"t1" OR trace_id:"t2")`, true},
		{`| trace_id="t1" | level="error"`, `trace_id:"t1" AND level:3`, `trace_id:"t1" AND level:3`, true},
		{`| trace_id="t1" or mixed="x"`, "*", "*", false},
		{`| graylog_message_id="01"`, `gl2_message_id:"01"`, `gl2_message_id:"01"`, true},
		// the index holds integers where a row can show 499.5.
		{`| status>=500`, `status:["499" TO *]`, `status:["500" TO *]`, true},
		{`| status="500"`, `status:"500"`, `status:"500"`, true},
		{`| status!="500"`, "*", `NOT status:"500"`, true},
		{`| ratio<0.5`, `ratio:[* TO "1.5"]`, `ratio:[* TO "0.5"}`, true},
		{`| trace_id > 5`, "_exists_:trace_id", "", false},
		{`| status > 5s`, "_exists_:status", "", false},
		// either field can take the name in a row.
		{`| user_id="u1"`, `(user\-id:"u1" OR user_id:"u1")`, "", false},
		{`| user_id_2="u1"`, "*", "", false},
		{`| unseen="x"`, "*", "", false},
		{`| drop __error__, __error_details__`, "*", "*", true},
		{`| __error__=""`, "*", "*", true},
		{`| status > 5s | __error__=""`, "_exists_:status", "", false},
		{`| json | trace_id="t1"`, "*", "", false},
		{`| label_format trace_id="x" | trace_id="t1"`, "*", "", false},
		{`| json | level="error"`, "level:3", "", false},
		{`| json | level="error" | drop __error__`, "level:3", "level:3", true},
		{`| json | level="error" | level>3 | drop __error__`, "level:3", "", false},
		{`| logfmt | line_format "{{.x}}" | decolorize | drop __error__, x`, "*", "*", true},
		{`| json | drop __error_details__`, "*", "", false},
		{`| json | drop __error__="JSONParserErr"`, "*", "", false},
		{`| json | drop __error__ | logfmt`, "*", "", false},
		{`| label_format level="x" | level="x" | drop __error__`, "*", "", false},
		{`| label_format x=level | level="" | drop __error__`, "*", "", false},
		{`| keep service_name | level=""`, "*", "", false},
		{`|= "payment failed"`, "(message:/.*[pP][aA][yY][mM][eE][nN][tT].*/ OR " + long + ")", "", false},
		{`|= "ab"`, "*", "", false},
		{"|= ``", "*", "*", true},
		{`|~ "(?i)" |~ ".*" |~ "x*(y|)" |~ "a|b*"`, "*", "*", true},
		{`| decolorize |= ""`, "*", "*", true},
		{`!= ""`, "*", "", false},
		{`|~ "^$"`, "*", "", false},
		{`|~ "a?b"`, "*", "", false},
		{`!= "payment"`, "*", "", false},
		{`|~ "(?i)time(d )?out|refused"`, "(message:/.*[rR][eE][fF][uU][sSſ][eE][dD].*/ OR message:/.*[tT][iI][mM][eE].*/ OR " + long + ")", "", false},
		{`|~ "a.*b"`, "*", "", false},
		{`| line_format "{{.x}}" |= "payment"`, "*", "", false},
		{`| json |= "payment"`, "(message:/.*[pP][aA][yY][mM][eE][nN][tT].*/ OR " + long + ")", "", false},
	} {
		t.Run(tt.pipeline, func(t *testing.T) {
			plan, err := model.Plan(parseSelector(t, `{service_name=~".+"} `+tt.pipeline))
			if err != nil {
				t.Fatal(err)
			}
			if plan.Query != tt.query || plan.Exact != tt.exact || (tt.exact && plan.Count != tt.count) {
				t.Fatalf("query %q count %q exact %v, want %q %q %v", plan.Query, plan.Count, plan.Exact, tt.query, tt.count, tt.exact)
			}
		})
	}
	model.RowLineFilters = true
	plan, err := model.Plan(parseSelector(t, `{service_name=~".+"} |= "payment"`))
	if err != nil || plan.Query != "*" {
		t.Fatalf("line filter pushed while turned off: %+v (%v)", plan, err)
	}
}

// the fields below were lost or ambiguous before names got a suffix.
func TestClashingFieldNamesKeepEveryValue(t *testing.T) {
	names := []string{"a-b", "a.b", "a_b", "service_name", "graylog_stream", "level", "source", "host"}
	response := graylog.TabularResponse{Schema: []graylog.Column{{Field: "timestamp"}, {Field: "message"}}}
	row := []any{"2026-12-10T12:00:00Z", "m"}
	for _, name := range names {
		response.Schema = append(response.Schema, graylog.Column{Field: name})
		value := any("v:" + name)
		if name == "level" {
			value = json.Number("42")
		} else if name == "source" {
			value = "Web-1"
		}
		row = append(row, value)
	}
	entry, err := (Model{ServiceField: "service"}).Entry(response, row)
	if err != nil {
		t.Fatal(err)
	}
	want := wire.Labels{
		"a_b": "v:a_b", "a_b_2": "v:a-b", "a_b_3": "v:a.b",
		"service_name_extracted": "v:service_name", "graylog_stream_extracted": "v:graylog_stream", "host_extracted": "v:host",
		"graylog_level": "42", "graylog_source": "Web-1",
	}
	if !reflect.DeepEqual(entry.StructuredMetadata, want) || entry.Labels["host"] != "web-1" || entry.Labels["level"] != "unknown" {
		t.Fatalf("metadata = %v, labels = %v", entry.StructuredMetadata, entry.Labels)
	}
}

func TestListFieldMatchesByElement(t *testing.T) {
	model := Model{ServiceField: "service", FieldTypes: []graylog.FieldType{keyword("service"), keyword("tags"), typed("codes", "long")}}
	response := graylog.TabularResponse{Schema: []graylog.Column{{Field: "timestamp"}, {Field: "message"}, {Field: "service"}, {Field: "tags"}, {Field: "codes"}}}
	for query, want := range map[string]bool{
		`{level=~".+",service_name="a"}`: true, `{level=~".+",service_name="c"}`: false, `{level=~".+",service_name!="a"}`: false, `{level=~".+",service_name!="c"}`: true,
		`{level=~".+",service_name="[\"a\",\"b\"]"}`: true, `{service_name=~".+"} | tags="x"`: true, `{service_name=~".+"} | tags!="x"`: false,
		`{service_name=~".+"} | tags!=""`: true, `{service_name=~".+"} | tags=~".+"`: true, `{service_name=~".+"} | tags=""`: false,
		`{service_name=~".+"} | codes=404 | __error__=""`: true, `{service_name=~".+"} | codes!=404`: false, `{service_name=~".+"} | codes!=500 | __error__=""`: true,
		`{service_name=~".+"} | codes>400`: true, `{service_name=~".+"} | codes>404`: false,
		// a label that a stage removed or replaced is no list any more.
		`{service_name=~".+"} | drop tags | tags="x"`: false, `{service_name=~".+"} | drop tags | tags!="x"`: true, `{service_name=~".+"} | keep service_name | tags="x"`: false,
		`{service_name=~".+"} | label_format t=tags | tags="x"`: false, `{service_name=~".+"} | label_format tags="" | tags="x"`: false,
	} {
		entry, err := model.Entry(response, []any{"2026-12-10T12:00:00Z", "m", []any{"a", "b"}, []any{"-", "x"}, []any{json.Number("200"), json.Number("404")}})
		if err != nil {
			t.Fatal(err)
		}
		plan, err := model.Plan(parseSelector(t, query))
		if err != nil || plan.Apply(&entry) != want {
			t.Fatalf("%s: want %v (%v)", query, want, err)
		}
	}
}

// the index cannot tell a list of dashes from the dash of a missing value.
func TestListOfDashesIsMissing(t *testing.T) {
	response := graylog.TabularResponse{Schema: []graylog.Column{{Field: "timestamp"}, {Field: "message"}, {Field: "tags"}}}
	entry, err := (Model{}).Entry(response, []any{"2026-12-10T12:00:00Z", "m", []any{"-", "-"}})
	if _, shown := entry.StructuredMetadata["tags"]; err != nil || shown {
		t.Fatalf("metadata = %v (%v)", entry.StructuredMetadata, err)
	}
}

func TestEntryNamesOnlyReadableStreams(t *testing.T) {
	model := Model{Streams: []graylog.Stream{{ID: "1", Title: "app"}}}
	response := graylog.TabularResponse{Schema: []graylog.Column{{Field: "timestamp"}, {Field: "message"}, {Field: "streams"}}}
	// graylog shows "" for an unreadable stream and the id of a deleted one.
	entry, err := model.Entry(response, []any{"2026-12-10T12:00:00Z", "m", []any{"app", "", "6b1b4f17f8e75e57f5d3730b"}})
	if err != nil || entry.StructuredMetadata["graylog_streams"] != "app" {
		t.Fatalf("metadata = %v (%v)", entry.StructuredMetadata, err)
	}
}

func typed(name, kind string) graylog.FieldType {
	return graylog.FieldType{Name: name, Type: graylog.FieldTypeInfo{Type: kind, Properties: []string{"enumerable"}}}
}

func TestSelectorMatchesOnlyStreamLabels(t *testing.T) {
	for _, tt := range []struct {
		query string
		match bool
	}{
		{`{service_name="db",trace_id="tr10"}`, false},
		{`{service_name="db",trace_id=""}`, true},
		{`{service_name="db",host="db-1"}`, true},
		{`{service_name="db"} | trace_id="tr10" and host="parsed"`, true},
	} {
		t.Run(tt.query, func(t *testing.T) {
			entry := Entry{
				Entry: wire.Entry{
					StructuredMetadata: wire.Labels{"trace_id": "tr10"},
					Parsed:             wire.Labels{"host": "parsed"},
				},
				Labels: wire.Labels{"service_name": "db", "host": "db-1"},
			}
			plan, err := (Model{}).Plan(parseSelector(t, tt.query))
			if err != nil {
				t.Fatal(err)
			}
			if got := plan.Apply(&entry); got != tt.match {
				t.Fatalf("matched = %v, want %v", got, tt.match)
			}
		})
	}
}

func TestUnsupportedStage(t *testing.T) {
	selector := &logql.LogSelectorExpr{Pipeline: []logql.Stage{&logql.UnwrapStage{}}}
	var unsupported *QueryError
	if _, err := (Model{}).Plan(selector); !errors.As(err, &unsupported) {
		t.Fatalf("expected query error, got %v", err)
	}
}

func parseSelector(t *testing.T, query string) *logql.LogSelectorExpr {
	t.Helper()
	parsed, err := logql.ParseExpr(query)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.(*logql.LogSelectorExpr)
}

func keyword(name string) graylog.FieldType {
	return graylog.FieldType{Name: name, Type: graylog.FieldTypeInfo{Type: "string", Properties: []string{"enumerable"}}}
}
