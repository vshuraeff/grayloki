// command loggen writes the logs of a simulated shop to graylog (gelf http) and
// to loki, the same lines with the same timestamps, so one query can be
// compared between both. It first fills in the past, then keeps up with the
// clock, and continues where it stopped after a restart.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	gelfWorkers = 16
	// seedSpan is how long after the anchor the fixtures of seed.sh end, with
	// the margin of the e2e window; loggen writes nothing before that.
	seedSpan  = 65 * time.Minute
	chunkSecs = 60
)

var syslogLevel = map[string]int{"critical": 2, "error": 3, "warn": 4, "info": 6, "debug": 7}

type config struct {
	gelfURL, lokiURL, anchorFile, stateFile string
	backfill                                time.Duration
	rate                                    float64
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Getenv); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("loggen stopped", "error", err)
		os.Exit(1)
	}
}

func loadConfig(env func(string) string) (config, error) {
	c := config{gelfURL: env("GELF_URL"), lokiURL: env("LOKI_URL"), anchorFile: env("ANCHOR_FILE"), stateFile: env("STATE_FILE")}
	if c.gelfURL == "" || c.lokiURL == "" || c.anchorFile == "" || c.stateFile == "" {
		return c, errors.New("GELF_URL, LOKI_URL, ANCHOR_FILE and STATE_FILE are required")
	}
	var err error
	if c.backfill, err = time.ParseDuration(env("BACKFILL")); err != nil || c.backfill < 0 {
		return c, fmt.Errorf("BACKFILL: want a duration of zero or more: %v", err)
	}
	if c.rate, err = strconv.ParseFloat(env("RATE"), 64); err != nil || c.rate <= 0 || c.rate > 100 {
		return c, fmt.Errorf("RATE: want requests per second in (0, 100]: %v", err)
	}
	return c, nil
}

// resume returns the instant after which events are sent: the last one sent,
// or the start of the backfill, and never inside the window of the fixtures.
func resume(c config, now time.Time) (time.Time, error) {
	raw, err := os.ReadFile(c.anchorFile)
	if err != nil {
		return time.Time{}, fmt.Errorf("seed anchor (run lab/seed.sh first): %w", err)
	}
	anchor, err := time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
	if err != nil {
		return time.Time{}, fmt.Errorf("seed anchor: %w", err)
	}
	from := now.Add(-c.backfill)
	if end := anchor.Add(seedSpan); from.Before(end) {
		from = end
	}
	raw, err = os.ReadFile(c.stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return from, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	last, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(raw)))
	if err != nil {
		return time.Time{}, fmt.Errorf("state file: %w", err)
	}
	if last.After(from) {
		from = last
	}
	return from, nil
}

func run(ctx context.Context, env func(string) string) error {
	c, err := loadConfig(env)
	if err != nil {
		return err
	}
	sent, err := resume(c, time.Now())
	if err != nil {
		return err
	}
	slog.Info("loggen started", "from", sent, "rate", c.rate)
	out := &sink{c: c, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: gelfWorkers}}}
	var pending []event
	// events outlive the second they begin in, so start early and skip what was sent.
	sec := sent.Add(-maxEventLifetime).Unix()
	live := false
	for {
		now := time.Now()
		until := now
		for i := 0; i < chunkSecs && sec <= now.Unix(); i++ {
			for _, e := range secondEvents(sec, c.rate) {
				if e.at.After(sent) {
					pending = append(pending, e)
				}
			}
			sec++
		}
		if next := time.Unix(sec, 0); next.Before(until) {
			until = next.Add(-time.Millisecond)
		}
		slices.SortStableFunc(pending, func(a, b event) int { return a.at.Compare(b.at) })
		n, _ := slices.BinarySearchFunc(pending, until.Add(1), func(e event, t time.Time) int { return e.at.Compare(t) })
		if n > 0 {
			if err := out.send(ctx, pending[:n]); err != nil {
				return err
			}
			sent = pending[n-1].at
			pending = slices.Delete(pending, 0, n)
			if err := os.WriteFile(c.stateFile, []byte(sent.Format(time.RFC3339Nano)+"\n"), 0o644); err != nil {
				return err
			}
		}
		if sec <= time.Now().Unix() {
			continue
		}
		if !live {
			live = true
			slog.Info("caught up with the clock", "messages", out.total)
		}
		select {
		case <-ctx.Done():
			slog.Info("stopping", "messages", out.total)
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

type sink struct {
	c     config
	http  *http.Client
	total int
}

// send delivers events to both stores, retrying until they accept or ctx ends.
func (s *sink) send(ctx context.Context, events []event) error {
	work := make(chan []byte)
	var wg sync.WaitGroup
	errs := make([]error, gelfWorkers)
	for i := range gelfWorkers {
		wg.Go(func() {
			for body := range work {
				if errs[i] == nil {
					errs[i] = s.post(ctx, s.c.gelfURL, body)
				}
			}
		})
	}
	for _, e := range events {
		work <- gelf(e)
	}
	close(work)
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := s.post(ctx, s.c.lokiURL, lokiPush(events)); err != nil {
		return err
	}
	s.total += len(events)
	return nil
}

func (s *sink) post(ctx context.Context, url string, body []byte) error {
	for wait := time.Second; ; wait = min(2*wait, 30*time.Second) {
		err := s.postOnce(ctx, url, body)
		if err == nil {
			return nil
		}
		if rejected := (*rejectedError)(nil); errors.As(err, &rejected) {
			return err
		}
		slog.Warn("retrying", "url", url, "error", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// rejectedError is a 4xx answer other than 429: sending the same body again cannot help.
type rejectedError struct {
	status int
	body   string
}

func (e *rejectedError) Error() string { return fmt.Sprintf("status %d: %s", e.status, e.body) }

func (s *sink) postOnce(ctx context.Context, url string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
	switch {
	case resp.StatusCode < 300:
		return nil
	case resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests:
		return &rejectedError{resp.StatusCode, string(answer)}
	}
	return fmt.Errorf("status %d: %s", resp.StatusCode, answer)
}

func gelf(e event) []byte {
	m := map[string]any{
		"version": "1.1", "host": e.host, "short_message": e.line, "level": syslogLevel[e.level],
		"timestamp": json.Number(fmt.Sprintf("%d.%03d", e.at.Unix(), e.at.UnixMilli()%1000)),
		"_service":  e.service, "_facility": e.facility, "_level_name": e.level, "_env": e.env, "_loggen_id": e.id,
	}
	for k, v := range e.fields {
		m["_"+k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

func lokiPush(events []event) []byte {
	type stream struct {
		Stream map[string]string `json:"stream"`
		Values [][3]any          `json:"values"`
	}
	streams := map[string]*stream{}
	for _, e := range events {
		key := strings.Join([]string{e.service, e.facility, e.level, e.host, e.env}, "\x00")
		st := streams[key]
		if st == nil {
			st = &stream{Stream: map[string]string{"service_name": e.service, "facility": e.facility, "level": e.level, "host": e.host, "env": e.env}}
			streams[key] = st
		}
		meta := map[string]string{"loggen_id": e.id}
		for k, v := range e.fields {
			meta[k] = fmt.Sprint(v)
		}
		st.Values = append(st.Values, [3]any{strconv.FormatInt(e.at.UnixNano(), 10), e.line, meta})
	}
	b, _ := json.Marshal(map[string]any{"streams": slices.Collect(maps.Values(streams))})
	return b
}
