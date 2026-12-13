package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeSecret(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func lookupOf(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func base(t *testing.T) map[string]string {
	return map[string]string{
		"GRAYLOKI_GRAYLOG_URL":          "http://172.31.77.10:9000",
		"GRAYLOKI_GRAFANA_URL":          "http://grafana:3000",
		"GRAYLOKI_WORKLOAD_SECRET_FILE": writeSecret(t, "fixture-one\n"),
	}
}

func TestLoadDefaults(t *testing.T) {
	got, err := Load(lookupOf(base(t)))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Listen: ":3100", GraylogURL: "http://172.31.77.10:9000", GrafanaURL: "http://grafana:3000",
		GrafanaIssuer: "http://grafana:3000/", GrafanaAudience: "org:1",
		WorkloadHeader: "X-Grayloki-Workload",
		AllowedAuth:    []string{"ldap"}, DenyUsers: []string{"admin"}, TrustedHeader: "Remote-User",
		ServiceField: "source", ScanLimit: 10000, MaxBuckets: 50000, LineSearch: true, TailPoll: time.Second, TailLateness: 30 * time.Second,
	}
	if got.WorkloadSecret.Reveal() != "fixture-one" {
		t.Fatalf("secret not loaded")
	}
	got.WorkloadSecret = ""
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestLoadOverrides(t *testing.T) {
	m := base(t)
	m["GRAYLOKI_LISTEN"] = "127.0.0.1:8080"
	m["GRAYLOKI_GRAFANA_URL"] = "https://grafana.example/"
	m["GRAYLOKI_GRAFANA_ISSUER"] = "https://grafana.example/root/"
	m["GRAYLOKI_GRAFANA_AUDIENCE"] = "org:7"
	m["GRAYLOKI_WORKLOAD_HEADER"] = "X-W"
	m["GRAYLOKI_ALLOWED_AUTH"] = " ldap , local ,,"
	m["GRAYLOKI_LOCAL_USERS"] = " uid1=alice, uid2=bob "
	m["GRAYLOKI_DENY_USERS"] = "admin, root"
	m["GRAYLOKI_TRUSTED_HEADER"] = "X-Remote"
	m["GRAYLOKI_SERVICE_FIELD"] = "app"
	m["GRAYLOKI_LABEL_FIELDS"] = "facility, env"
	m["GRAYLOKI_SCAN_LIMIT"] = "50"
	m["GRAYLOKI_MAX_BUCKETS"] = "60"
	m["GRAYLOKI_LINE_SEARCH"] = "false"
	m["GRAYLOKI_TAIL_POLL"] = "250ms"
	m["GRAYLOKI_TAIL_LATENESS"] = "0s"
	got, err := Load(lookupOf(m))
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name      string
		got, want any
	}{
		{"listen", got.Listen, "127.0.0.1:8080"},
		{"issuer", got.GrafanaIssuer, "https://grafana.example/root/"},
		{"aud", got.GrafanaAudience, "org:7"},
		{"header", got.WorkloadHeader, "X-W"},
		{"auth", got.AllowedAuth, []string{"ldap", "local"}},
		{"local users", got.LocalUsers, []string{"uid1=alice", "uid2=bob"}},
		{"deny", got.DenyUsers, []string{"admin", "root"}},
		{"trusted", got.TrustedHeader, "X-Remote"},
		{"service", got.ServiceField, "app"},
		{"labels", got.LabelFields, []string{"facility", "env"}},
		{"scan", got.ScanLimit, 50},
		{"buckets", got.MaxBuckets, 60},
		{"line search", got.LineSearch, false},
		{"poll", got.TailPoll, 250 * time.Millisecond},
		{"lateness", got.TailLateness, time.Duration(0)},
	}
	for _, c := range checks {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: got %v want %v", c.name, c.got, c.want)
		}
	}
}

func TestDefaultIssuerNoDoubleSlash(t *testing.T) {
	m := base(t)
	m["GRAYLOKI_GRAFANA_URL"] = "https://g.example/"
	got, err := Load(lookupOf(m))
	if err != nil {
		t.Fatal(err)
	}
	if got.GrafanaIssuer != "https://g.example/" {
		t.Fatalf("issuer %q", got.GrafanaIssuer)
	}
}

func TestSecretTrim(t *testing.T) {
	for in, want := range map[string]string{"abc": "abc", "abc\n": "abc", "abc\r\n": "abc", " abc \n": " abc "} {
		m := base(t)
		m["GRAYLOKI_WORKLOAD_SECRET_FILE"] = writeSecret(t, in)
		got, err := Load(lookupOf(m))
		if err != nil {
			t.Fatal(err)
		}
		if got.WorkloadSecret.Reveal() != want {
			t.Errorf("%q: got %q want %q", in, got.WorkloadSecret.Reveal(), want)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	empty := writeSecret(t, "\n")
	cases := []struct {
		name  string
		edit  func(m map[string]string)
		wants []string
	}{
		{"all missing", func(m map[string]string) { clear(m) }, []string{
			"GRAYLOKI_GRAYLOG_URL is required", "GRAYLOKI_GRAFANA_URL is required", "GRAYLOKI_WORKLOAD_SECRET_FILE is required"}},
		{"bad url", func(m map[string]string) { m["GRAYLOKI_GRAYLOG_URL"] = "graylog:9000" }, []string{"GRAYLOKI_GRAYLOG_URL"}},
		{"bad scheme", func(m map[string]string) { m["GRAYLOKI_GRAFANA_URL"] = "ftp://x" }, []string{"GRAYLOKI_GRAFANA_URL"}},
		{"url no host", func(m map[string]string) { m["GRAYLOKI_GRAYLOG_URL"] = "http://:9000" }, []string{"GRAYLOKI_GRAYLOG_URL", "hostname"}},
		{"grafana url no host", func(m map[string]string) { m["GRAYLOKI_GRAFANA_URL"] = "https://" }, []string{"GRAYLOKI_GRAFANA_URL", "hostname"}},
		{"bad issuer", func(m map[string]string) { m["GRAYLOKI_GRAFANA_ISSUER"] = "this is not a URL" }, []string{"GRAYLOKI_GRAFANA_ISSUER"}},
		{"issuer no host", func(m map[string]string) { m["GRAYLOKI_GRAFANA_ISSUER"] = "http://:80/" }, []string{"GRAYLOKI_GRAFANA_ISSUER", "hostname"}},
		{"port too large", func(m map[string]string) { m["GRAYLOKI_LISTEN"] = "127.0.0.1:65536" }, []string{"GRAYLOKI_LISTEN", "0 to 65535"}},
		{"port not numeric", func(m map[string]string) { m["GRAYLOKI_LISTEN"] = ":http" }, []string{"GRAYLOKI_LISTEN", "0 to 65535"}},
		{"bad listen", func(m map[string]string) { m["GRAYLOKI_LISTEN"] = "3100" }, []string{"GRAYLOKI_LISTEN"}},
		{"non-bool", func(m map[string]string) { m["GRAYLOKI_LINE_SEARCH"] = "maybe" }, []string{"GRAYLOKI_LINE_SEARCH", "not true or false"}},
		{"non-int", func(m map[string]string) { m["GRAYLOKI_SCAN_LIMIT"] = "many" }, []string{"GRAYLOKI_SCAN_LIMIT", "not an integer"}},
		{"zero", func(m map[string]string) { m["GRAYLOKI_MAX_BUCKETS"] = "0" }, []string{"GRAYLOKI_MAX_BUCKETS", "must be positive"}},
		{"negative", func(m map[string]string) { m["GRAYLOKI_SCAN_LIMIT"] = "-5" }, []string{"GRAYLOKI_SCAN_LIMIT", "must be positive"}},
		{"bad duration", func(m map[string]string) { m["GRAYLOKI_TAIL_POLL"] = "soon" }, []string{"GRAYLOKI_TAIL_POLL", "not a duration"}},
		{"zero duration", func(m map[string]string) { m["GRAYLOKI_TAIL_POLL"] = "0s" }, []string{"GRAYLOKI_TAIL_POLL", "must be positive"}},
		{"negative lateness", func(m map[string]string) { m["GRAYLOKI_TAIL_LATENESS"] = "-1s" }, []string{"GRAYLOKI_TAIL_LATENESS", "must not be negative"}},
		{"missing file", func(m map[string]string) { m["GRAYLOKI_WORKLOAD_SECRET_FILE"] = "/nonexistent/secret" }, []string{"cannot read"}},
		{"empty file", func(m map[string]string) { m["GRAYLOKI_WORKLOAD_SECRET_FILE"] = empty }, []string{"is empty"}},
		{"several", func(m map[string]string) {
			delete(m, "GRAYLOKI_GRAFANA_URL")
			m["GRAYLOKI_SCAN_LIMIT"] = "0"
			m["GRAYLOKI_TAIL_POLL"] = "x"
		}, []string{"GRAYLOKI_GRAFANA_URL", "GRAYLOKI_SCAN_LIMIT", "GRAYLOKI_TAIL_POLL"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base(t)
			tc.edit(m)
			_, err := Load(lookupOf(m))
			if err == nil {
				t.Fatal("want error")
			}
			for _, w := range tc.wants {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
		})
	}
}

func TestSecretNeverLeaks(t *testing.T) {
	const needle = "fixture-needle"
	m := base(t)
	m["GRAYLOKI_WORKLOAD_SECRET_FILE"] = writeSecret(t, needle+"\n")
	m["GRAYLOKI_SCAN_LIMIT"] = "bad"
	_, err := Load(lookupOf(m))
	if err == nil || strings.Contains(err.Error(), needle) {
		t.Fatalf("error leaks or missing: %v", err)
	}

	m["GRAYLOKI_SCAN_LIMIT"] = "5"
	c, err := Load(lookupOf(m))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), fmt.Sprintf("%v", c.WorkloadSecret)} {
		if strings.Contains(s, needle) {
			t.Errorf("output leaks secret: %s", s)
		}
	}
}

// TestURLCredentials refuses a Graylog URL with user info, which net/http
// would send as Basic credentials beside every trusted-header login, and keeps
// URL values out of every error, as a malformed one can hold a password.
func TestURLCredentials(t *testing.T) {
	const user, pass = "fixture-user", "fixture-pass"
	for _, tc := range []struct{ name, value string }{
		{"user info", "http://" + user + ":" + pass + "@graylog:9000"},
		{"malformed with user info", "http://" + user + ":" + pass + "@graylog:9000/%zz"},
		{"no host with user info", "http://" + user + ":" + pass + "@:9000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := base(t)
			m["GRAYLOKI_GRAYLOG_URL"] = tc.value
			_, err := Load(lookupOf(m))
			if err == nil || !strings.Contains(err.Error(), "GRAYLOKI_GRAYLOG_URL") {
				t.Fatalf("error %v does not name GRAYLOKI_GRAYLOG_URL", err)
			}
			if strings.Contains(err.Error(), user) || strings.Contains(err.Error(), pass) {
				t.Fatalf("error leaks the URL: %v", err)
			}
		})
	}
}

func TestIssuerVerbatim(t *testing.T) {
	for _, iss := range []string{"https://grafana.example/root", "https://grafana.example/root/"} {
		m := base(t)
		m["GRAYLOKI_GRAFANA_ISSUER"] = iss
		got, err := Load(lookupOf(m))
		if err != nil {
			t.Fatal(err)
		}
		if got.GrafanaIssuer != iss {
			t.Errorf("issuer %q changed to %q", iss, got.GrafanaIssuer)
		}
	}
}

func TestListenPorts(t *testing.T) {
	for _, l := range []string{":3100", ":0", "127.0.0.1:65535", "[::1]:8080"} {
		m := base(t)
		m["GRAYLOKI_LISTEN"] = l
		if _, err := Load(lookupOf(m)); err != nil {
			t.Errorf("%q: %v", l, err)
		}
	}
}
