// Package config parses and validates the grayloki environment configuration.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Secret holds a credential and never prints its value.
type Secret string

const redacted = "[redacted]"

func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return redacted }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (s Secret) Reveal() string             { return string(s) }

// Config is the validated service configuration.
type Config struct {
	Listen          string
	GraylogURL      string
	GrafanaURL      string
	GrafanaIssuer   string
	GrafanaAudience string
	WorkloadHeader  string
	WorkloadSecret  Secret
	AllowedAuth     []string
	LocalUsers      []string
	DenyUsers       []string
	TrustedHeader   string
	ServiceField    string
	LabelFields     []string
	ScanLimit       int
	MaxBuckets      int
	LineSearch      bool
	TailPoll        time.Duration
	TailLateness    time.Duration
}

// Load reads the configuration through lookup and reports every problem at once.
func Load(lookup func(string) (string, bool)) (Config, error) {
	l := loader{lookup: lookup}

	c := Config{
		Listen:          l.str("GRAYLOKI_LISTEN", ":3100"),
		GraylogURL:      l.url("GRAYLOKI_GRAYLOG_URL"),
		GrafanaURL:      l.url("GRAYLOKI_GRAFANA_URL"),
		GrafanaAudience: l.str("GRAYLOKI_GRAFANA_AUDIENCE", "org:1"),
		WorkloadHeader:  l.str("GRAYLOKI_WORKLOAD_HEADER", "X-Grayloki-Workload"),
		AllowedAuth:     l.list("GRAYLOKI_ALLOWED_AUTH", "ldap"),
		LocalUsers:      l.list("GRAYLOKI_LOCAL_USERS", ""),
		DenyUsers:       l.list("GRAYLOKI_DENY_USERS", "admin"),
		TrustedHeader:   l.str("GRAYLOKI_TRUSTED_HEADER", "Remote-User"),
		ServiceField:    l.str("GRAYLOKI_SERVICE_FIELD", "source"),
		LabelFields:     l.list("GRAYLOKI_LABEL_FIELDS", ""),
		ScanLimit:       l.positiveInt("GRAYLOKI_SCAN_LIMIT", 10000),
		MaxBuckets:      l.positiveInt("GRAYLOKI_MAX_BUCKETS", 50000),
		LineSearch:      l.boolean("GRAYLOKI_LINE_SEARCH", true),
		TailPoll:        l.duration("GRAYLOKI_TAIL_POLL", time.Second, false),
		TailLateness:    l.duration("GRAYLOKI_TAIL_LATENESS", 30*time.Second, true),
	}
	if u, err := url.Parse(c.GraylogURL); err == nil && u.User != nil {
		// net/http would send these credentials beside every trusted-header login.
		l.fail("GRAYLOKI_GRAYLOG_URL must not carry user info; grayloki signs in to Graylog as each user")
	}
	if v, ok := l.get("GRAYLOKI_GRAFANA_ISSUER"); ok {
		if l.checkURL("GRAYLOKI_GRAFANA_ISSUER", v) {
			c.GrafanaIssuer = v
		}
	} else if c.GrafanaURL != "" {
		c.GrafanaIssuer = strings.TrimRight(c.GrafanaURL, "/") + "/"
	}

	if _, port, err := net.SplitHostPort(c.Listen); err != nil {
		l.fail("GRAYLOKI_LISTEN: %q is not a host:port address", c.Listen)
	} else if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		l.fail("GRAYLOKI_LISTEN: port %q is not an integer from 0 to 65535", port)
	}
	c.WorkloadSecret = l.secretFile("GRAYLOKI_WORKLOAD_SECRET_FILE")

	if len(l.errs) > 0 {
		return Config{}, errors.Join(l.errs...)
	}
	return c, nil
}

type loader struct {
	lookup func(string) (string, bool)
	errs   []error
}

func (l *loader) fail(format string, args ...any) {
	l.errs = append(l.errs, fmt.Errorf(format, args...))
}

// get returns the trimmed value; an empty value counts as unset.
func (l *loader) get(name string) (string, bool) {
	v, ok := l.lookup(name)
	v = strings.TrimSpace(v)
	return v, ok && v != ""
}

func (l *loader) str(name, def string) string {
	if v, ok := l.get(name); ok {
		return v
	}
	return def
}

func (l *loader) list(name, def string) []string {
	raw := l.str(name, def)
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (l *loader) url(name string) string {
	v, ok := l.get(name)
	if !ok {
		l.fail("%s is required", name)
		return ""
	}
	if !l.checkURL(name, v) {
		return ""
	}
	return v
}

// checkURL requires an absolute http or https URL with a hostname; the error
// omits the value, which can hold credentials.
func (l *loader) checkURL(name, v string) bool {
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		l.fail("%s is not an absolute http or https URL with a hostname", name)
		return false
	}
	return true
}

func (l *loader) positiveInt(name string, def int) int {
	v, ok := l.get(name)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.fail("%s: %q is not an integer", name, v)
		return def
	}
	if n <= 0 {
		l.fail("%s: %d must be positive", name, n)
	}
	return n
}

func (l *loader) boolean(name string, def bool) bool {
	v, ok := l.get(name)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.fail("%s: %q is not true or false", name, v)
	}
	return b
}

// duration reads a positive duration, or a non-negative one when zero is allowed.
func (l *loader) duration(name string, def time.Duration, zero bool) time.Duration {
	v, ok := l.get(name)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		l.fail("%s: %q is not a duration such as 1s", name, v)
		return def
	}
	switch {
	case d < 0 && zero:
		l.fail("%s: %s must not be negative", name, v)
	case d <= 0 && !zero:
		l.fail("%s: %s must be positive", name, v)
	}
	return d
}

// secretFile reads the secret; errors name the file, never its content.
func (l *loader) secretFile(name string) Secret {
	path, ok := l.get(name)
	if !ok {
		l.fail("%s is required", name)
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		l.fail("%s: cannot read %q: %v", name, path, err)
		return ""
	}
	s := strings.TrimRight(string(b), "\r\n")
	if s == "" {
		l.fail("%s: file %q is empty", name, path)
		return ""
	}
	return Secret(s)
}
