// sniffer: logging reverse proxy in front of loki, or a stub when UPSTREAM is empty.
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type record struct {
	Time     time.Time           `json:"time"`
	Method   string              `json:"method"`
	Path     string              `json:"path"`
	Query    map[string][]string `json:"query,omitempty"`
	Headers  map[string]string   `json:"headers"`
	Body     string              `json:"body,omitempty"`
	Status   int                 `json:"status"`
	RespSize int                 `json:"resp_size"`
	RespHead string              `json:"resp_head,omitempty"`
	Millis   int64               `json:"ms"`
}

var (
	mu  sync.Mutex
	out *os.File
)

func emit(r record) {
	b, _ := json.Marshal(r)
	mu.Lock()
	defer mu.Unlock()
	out.Write(append(b, '\n'))
}

// identity and workload headers are credentials; the recorder keeps only their
// length. main adds the workload header under its configured name.
var secretHeaders = map[string]bool{"Authorization": true, "Cookie": true, "X-Grafana-Id": true, "X-Grayloki-Workload": true}

// redact adds a header the recorder keeps only the length of.
func redact(name string) { secretHeaders[http.CanonicalHeaderKey(name)] = true }

func headers(h http.Header) map[string]string {
	m := map[string]string{}
	for k, v := range h {
		val := strings.Join(v, ", ")
		if secretHeaders[k] {
			val = "<redacted len=" + itoa(len(val)) + ">"
		}
		m[k] = val
	}
	return m
}

func itoa(n int) string    { return strings.TrimSpace(strings.Repeat(" ", 0) + jsonNum(n)) }
func jsonNum(n int) string { b, _ := json.Marshal(n); return string(b) }

type recorder struct {
	http.ResponseWriter
	status int
	size   int
	head   bytes.Buffer
}

func (r *recorder) WriteHeader(s int) { r.status = s; r.ResponseWriter.WriteHeader(s) }
func (r *recorder) Write(p []byte) (int, error) {
	if r.head.Len() < 2048 {
		n := 2048 - r.head.Len()
		if n > len(p) {
			n = len(p)
		}
		r.head.Write(p[:n])
	}
	r.size += len(p)
	return r.ResponseWriter.Write(p)
}
func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// stub answers: minimal valid loki shapes
func stub(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/buildinfo"):
		io.WriteString(w, `{"version":"3.6.0","revision":"stub","branch":"stub","goVersion":"go1.27"}`)
	case strings.HasSuffix(p, "/labels"), strings.Contains(p, "/label/"):
		io.WriteString(w, `{"status":"success","data":[]}`)
	case strings.HasSuffix(p, "/series"):
		io.WriteString(w, `{"status":"success","data":[]}`)
	case strings.HasSuffix(p, "/query_range"), strings.HasSuffix(p, "/query"):
		io.WriteString(w, `{"status":"success","data":{"resultType":"streams","result":[],"stats":{}}}`)
	default:
		io.WriteString(w, `{}`)
	}
}

func main() {
	listen := envOr("LISTEN", ":3101")
	redact(envOr("WORKLOAD_HEADER", "X-Grayloki-Workload"))
	var err error
	out, err = os.OpenFile(envOr("LOG_FILE", "/captures/requests.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	var next http.Handler = http.HandlerFunc(stub)
	if up := os.Getenv("UPSTREAM"); up != "" {
		u, err := url.Parse(up)
		if err != nil {
			log.Fatal(err)
		}
		next = httputil.NewSingleHostReverseProxy(u)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		var body []byte
		if r.Body != nil && r.Header.Get("Upgrade") == "" {
			body, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		rec := &recorder{ResponseWriter: w, status: 200}
		if r.Header.Get("Upgrade") != "" {
			// websocket: do not wrap the writer, hijack must work
			emit(record{Time: start, Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Headers: headers(r.Header), Status: 101})
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(rec, r)
		emit(record{Time: start, Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Headers: headers(r.Header),
			Body: string(body), Status: rec.status, RespSize: rec.size, RespHead: rec.head.String(), Millis: time.Since(start).Milliseconds()})
	})
	log.Printf("sniffer listening on %s upstream=%q", listen, os.Getenv("UPSTREAM"))
	log.Fatal(http.ListenAndServe(listen, h))
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
