// package wire encodes Loki v1 HTTP responses and WebSocket tail frames.
package wire

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const success = "success"

type Labels map[string]string

func (labels Labels) MarshalJSON() ([]byte, error) {
	if labels == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(map[string]string(labels))
}

type jsonArray[T any] []T

func (items jsonArray[T]) MarshalJSON() ([]byte, error) {
	if items == nil {
		return []byte("[]"), nil
	}
	return json.Marshal([]T(items))
}

func WriteJSON(w http.ResponseWriter, value any) error {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		return fmt.Errorf("write Loki JSON response: %w", err)
	}
	return nil
}

func WriteError(w http.ResponseWriter, status int, message string) error {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if _, err := io.WriteString(w, message); err != nil {
		return fmt.Errorf("write Loki error response: %w", err)
	}
	return nil
}
