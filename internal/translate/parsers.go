package translate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"grayloki/internal/logql"
)

type pathPart struct {
	key   string
	index *int
}

func compileJSON(stage *logql.JSONStage) (entryCheck, error) {
	paths := make([][]pathPart, 0, len(stage.Params))
	for _, param := range stage.Params {
		path, err := parsePath(param.Expr)
		if err != nil || len(path) == 0 {
			return nil, &QueryError{Message: fmt.Sprintf("invalid JSON path %q", param.Expr), Cause: err}
		}
		paths = append(paths, path)
	}
	return func(entry *Entry) bool {
		if len(paths) == 0 {
			// like Loki, keep the fields read before a syntax error.
			if err := walkJSON([]byte(entry.Line), "", entry.extract); err != nil {
				entry.setError("JSONParserErr", err)
			}
			return true
		}
		// like Loki, expressions look only at the first character for errors.
		switch {
		case entry.Line == "":
			return true
		case !strings.ContainsRune("{[\"", rune(entry.Line[0])):
			entry.setError("JSONParserErr", nil)
			return true
		}
		for i, path := range paths {
			entry.extract(stage.Params[i].Name, jsonLabelValue(jsonValue(entry.Line, path)))
		}
		return true
	}, nil
}

func parsePath(path string) ([]pathPart, error) {
	var parts []pathPart
	for path != "" {
		if path[0] == '[' {
			path = path[1:]
			if strings.HasPrefix(path, "\"") {
				end := quotedLength(path)
				if end == 0 || end >= len(path) || path[end] != ']' {
					return nil, fmt.Errorf("malformed quoted key")
				}
				var key string
				if err := json.Unmarshal([]byte(path[:end]), &key); err != nil {
					return nil, err
				}
				parts = append(parts, pathPart{key: key})
				path = path[end+1:]
			} else {
				index, rest, ok := strings.Cut(path, "]")
				i, err := strconv.Atoi(index)
				if !ok || err != nil || i < 0 {
					return nil, fmt.Errorf("malformed array index")
				}
				parts = append(parts, pathPart{index: &i})
				path = rest
			}
		} else {
			end := strings.IndexAny(path, ".[")
			if end < 0 {
				end = len(path)
			}
			key := path[:end]
			if key == "" || SanitizeLabelName(key) != key {
				return nil, fmt.Errorf("malformed field name")
			}
			parts = append(parts, pathPart{key: key})
			path = path[end:]
		}
		switch {
		case path == "" || path[0] == '[':
		case path[0] == '.' && len(path) > 1 && path[1] != '[':
			path = path[1:]
		default:
			return nil, fmt.Errorf("malformed path separator")
		}
	}
	return parts, nil
}

// jsonValue reads the first value at path. What follows it can be malformed.
func jsonValue(line string, path []pathPart) json.RawMessage {
	dec := json.NewDecoder(strings.NewReader(line))
	var value json.RawMessage
	for _, part := range path {
		token, err := dec.Token()
		if err != nil || (part.index == nil && token != json.Delim('{')) || (part.index != nil && token != json.Delim('[')) {
			return nil
		}
		for i := 0; ; i++ {
			if !dec.More() {
				return nil
			}
			found := part.index != nil && i == *part.index
			if part.index == nil {
				key, err := dec.Token()
				if err != nil {
					return nil
				}
				found = key == part.key
			}
			if found {
				break
			}
			if dec.Decode(&value) != nil {
				return nil
			}
		}
	}
	if dec.Decode(&value) != nil {
		return nil
	}
	return value
}

func walkJSON(object json.RawMessage, prefix string, add func(string, string)) error {
	dec := json.NewDecoder(bytes.NewReader(object))
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token != json.Delim('{') {
		return fmt.Errorf("expected a JSON object")
	}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		name := prefix + SanitizeLabelName(token.(string))
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		switch raw[0] {
		case '{':
			if err := walkJSON(raw, name+"_", add); err != nil {
				return err
			}
		case '[', 'n':
		default:
			add(name, jsonLabelValue(raw))
		}
	}
	_, err = dec.Token()
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func jsonLabelValue(value json.RawMessage) string {
	if len(value) == 0 || bytes.Equal(value, []byte("null")) {
		return ""
	}
	if value[0] == '"' {
		var result string
		if json.Unmarshal(value, &result) == nil {
			return result
		}
	}
	return string(value)
}

func compileLogfmt(stage *logql.LogfmtStage) entryCheck {
	return func(entry *Entry) bool {
		var extracted map[string]string
		if len(stage.Params) != 0 {
			extracted = make(map[string]string, len(stage.Params))
		}
		err := scanLogfmt(entry.Line, stage.Strict, func(key, value string) {
			if extracted != nil {
				extracted[key] = value
				return
			}
			if value != "" || stage.KeepEmpty {
				entry.extract(SanitizeLabelName(key), value)
			}
		})
		for _, param := range stage.Params {
			entry.extract(param.Name, extracted[param.Expr])
		}
		if err != nil {
			entry.setError("LogfmtParserErr", err)
		}
		return true
	}
}

// logfmtSpace is the separator of Loki's logfmt decoder: every ASCII control
// character, and no Unicode space.
func logfmtSpace(char rune) bool { return char <= ' ' }

func scanLogfmt(line string, strict bool, add func(string, string)) error {
	for {
		line = strings.TrimLeftFunc(line, logfmtSpace)
		if line == "" {
			return nil
		}
		end := strings.IndexFunc(line, func(char rune) bool { return char == '=' || logfmtSpace(char) })
		if end < 0 {
			end = len(line)
		}
		key := line[:end]
		line = line[end:]
		value := ""
		valid := key != "" && !strings.ContainsAny(key, "\"\uFFFD")
		if strings.HasPrefix(line, "=") {
			line = line[1:]
			end := strings.IndexFunc(line, logfmtSpace)
			if end < 0 {
				end = len(line)
			}
			if strings.HasPrefix(line, "\"") {
				quoted := quotedLength(line)
				if quoted != 0 {
					unquoted, err := strconv.Unquote(line[:quoted])
					value = unquoted
					rest := line[quoted:]
					valid = valid && err == nil && (rest == "" || strings.TrimLeftFunc(rest, logfmtSpace) != rest)
					end = quoted
				} else {
					// an unterminated quote takes the rest of the line.
					valid, end = false, len(line)
				}
			} else {
				value = line[:end]
				valid = valid && !strings.ContainsAny(value, "=\"")
			}
			line = line[end:]
		}
		if valid {
			add(key, value)
		} else if strict {
			return fmt.Errorf("invalid logfmt key/value pair")
		}
	}
}

func quotedLength(text string) int {
	for i := 1; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return 0
}
