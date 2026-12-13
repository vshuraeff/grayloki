package translate

import (
	"maps"
	"strings"
	"text/template"
	"time"

	"grayloki/internal/logql"
	"grayloki/internal/lokiapi/wire"
)

func parseTemplate(value string) (*template.Template, error) {
	return template.New("logql").Option("missingkey=zero").Funcs(template.FuncMap{
		"lower":         strings.ToLower,
		"upper":         strings.ToUpper,
		"trim":          strings.TrimSpace,
		"trimAll":       func(cut, value string) string { return strings.Trim(value, cut) },
		"trimPrefix":    func(prefix, value string) string { return strings.TrimPrefix(value, prefix) },
		"trimSuffix":    func(suffix, value string) string { return strings.TrimSuffix(value, suffix) },
		"contains":      func(sub, value string) bool { return strings.Contains(value, sub) },
		"hasPrefix":     func(prefix, value string) bool { return strings.HasPrefix(value, prefix) },
		"hasSuffix":     func(suffix, value string) bool { return strings.HasSuffix(value, suffix) },
		"replace":       func(old, replacement, value string) string { return strings.ReplaceAll(value, old, replacement) },
		"__line__":      func() string { return "" },
		"__timestamp__": func() time.Time { return time.Time{} },
	}).Parse(value)
}

func formatEntry(tmpl *template.Template, entry *Entry, labels wire.Labels) (string, error) {
	bound, err := tmpl.Clone()
	if err != nil {
		return "", err
	}
	bound.Funcs(template.FuncMap{
		"__line__":      func() string { return entry.Line },
		"__timestamp__": func() time.Time { return time.Unix(0, entry.TimestampNanos).UTC() },
	})
	var out strings.Builder
	if err := bound.Execute(&out, labels); err != nil {
		return "", err
	}
	return out.String(), nil
}

func (e *Entry) combinedLabels() wire.Labels {
	out := make(wire.Labels, len(e.Labels)+len(e.StructuredMetadata)+len(e.Parsed))
	maps.Copy(out, e.Labels)
	maps.Copy(out, e.StructuredMetadata)
	maps.Copy(out, e.Parsed)
	return out
}

// setLine replaces the line. Its bytes then count in place of the size that
// Graylog accounted, as Loki counts a rewritten line.
func (e *Entry) setLine(line string) {
	e.Line, e.AccountedBytes = line, uint64(len(line))
}

func compileLineFormat(value string) (entryCheck, error) {
	tmpl, err := parseTemplate(value)
	if err != nil {
		return nil, &QueryError{Message: "invalid line_format template", Cause: err}
	}
	return func(entry *Entry) bool {
		output, err := formatEntry(tmpl, entry, entry.combinedLabels())
		if err != nil {
			entry.setError("TemplateFormatErr", err)
		} else {
			entry.setLine(output)
		}
		return true
	}, nil
}

func compileLabelFormat(formats []logql.LabelFormat) (entryCheck, error) {
	templates := make([]*template.Template, len(formats))
	seen := make(map[string]bool, len(formats))
	for i, format := range formats {
		if format.Name == errorLabel || seen[format.Name] {
			return nil, &QueryError{Message: "invalid label_format destination " + format.Name}
		}
		seen[format.Name] = true
		if !format.Rename {
			tmpl, err := parseTemplate(format.Value)
			if err != nil {
				return nil, &QueryError{Message: "invalid label_format template for " + format.Name, Cause: err}
			}
			templates[i] = tmpl
		}
	}
	return func(entry *Entry) bool {
		var snapshot wire.Labels
		for i, format := range formats {
			if format.Rename {
				if raw, category := entry.lookup(format.Value); category != nil {
					entry.deleteLabel(format.Name)
					entry.setParsed(format.Name, raw)
					entry.deleteLabel(format.Value)
				}
				continue
			}
			if snapshot == nil {
				snapshot = entry.combinedLabels()
			}
			output, err := formatEntry(templates[i], entry, snapshot)
			if err != nil {
				entry.setError("TemplateFormatErr", err)
				continue
			}
			entry.deleteLabel(format.Name)
			entry.setParsed(format.Name, output)
		}
		return true
	}, nil
}
