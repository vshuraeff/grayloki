package logql

import "fmt"

// ParseError reports where and why a query was rejected. Line and Col are
// 1-based (Col counts characters), Offset is the 0-based byte offset.
type ParseError struct {
	Line   int
	Col    int
	Offset int
	Msg    string
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("parse error at line %d, col %d: %s", e.Line, e.Col, e.Msg)
}

func errorAt(pos position, format string, args ...any) *ParseError {
	return &ParseError{Line: pos.line, Col: pos.col, Offset: pos.offset, Msg: fmt.Sprintf(format, args...)}
}
