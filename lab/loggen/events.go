package main

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"
)

// event is one log line of the simulated shop.
type event struct {
	id       string
	at       time.Time // whole milliseconds, graylog's precision
	service  string
	facility string // shop, infra or security: the graylog stream
	level    string
	host     string
	env      string
	line     string
	fields   map[string]any
}

// the incident schedule, in minutes of every hour.
const (
	deployMinute     = 5
	paymentsFrom     = 10 // the payment provider times out
	paymentsTo       = 14
	lockFrom         = 25 // postgres lock waits slow the shop down
	lockTo           = 27
	bruteForceFrom   = 40 // password guessing from one address
	bruteForceTo     = 43
	burstMinute      = 50 // ten times the traffic
	burstMultiplier  = 10
	attackerIP       = "198.51.100.66"
	attackedUser     = "u-1042"
	maxEventLifetime = 10 * time.Second // the longest a second's events run on
)

var (
	agents = []string{
		"Mozilla/5.0 (X11; Linux x86_64) Firefox/145.0",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) Safari/605.1.15",
		"curl/8.17.0",
	}
	tiers = []string{"free", "free", "silver", "gold"}
	// odd lines for checking how a client renders and filters text.
	odd = []string{
		"кириллица: заказ №42 «оплачен», сумма 1 299,00 ₽",
		"quotes \"double\" 'single' `backtick` and a backslash C:\\temp\\new",
		"<script>alert('html must stay text')</script> &amp; <b>bold</b>",
		"\x1b[31mred ansi\x1b[0m and \x1b[1;32mbold green\x1b[0m",
		"tabs\tand\ttrailing spaces   ",
		"lucene specials + - && || ! ( ) { } [ ] ^ ~ * ? : / in one line",
		"{\"broken\": \"json\", \"no_end\": ",
		"日本語 العربية עברית mixed scripts",
		"long line " + strings.Repeat("0123456789abcdef ", 300) + "end of long line",
	}
)

// secondEvents returns the events that begin in second sec. It is a pure
// function of its arguments, so a restart can produce the same events again.
func secondEvents(sec int64, rate float64) []event {
	g := &generator{
		r:     rand.New(rand.NewPCG(uint64(sec), 0x6c6f6767656e)),
		sec:   sec,
		start: time.Unix(sec, 0).UTC(),
	}
	minute, second := g.start.Minute(), g.start.Second()
	if minute == burstMinute {
		rate *= burstMultiplier
	}
	for rate > 0 {
		if rate >= 1 || g.r.Float64() < rate {
			g.request(minute)
		}
		rate--
	}
	g.background(minute, second)
	slices.SortStableFunc(g.events, func(a, b event) int { return a.at.Compare(b.at) })
	return g.events
}

type generator struct {
	r      *rand.Rand
	sec    int64
	start  time.Time
	events []event
}

func (g *generator) add(offset time.Duration, service, facility, level, line string, fields map[string]any) {
	if fields == nil {
		fields = map[string]any{}
	}
	hosts := 2
	if service == "postgres" {
		hosts = 1
	}
	g.events = append(g.events, event{
		id: fmt.Sprintf("lg-%d-%d", g.sec, len(g.events)), at: g.start.Add(offset).Truncate(time.Millisecond),
		service: service, facility: facility, level: level, env: "prod",
		host: fmt.Sprintf("%s-%d", service, 1+g.r.IntN(hosts)), line: line, fields: fields,
	})
}

func (g *generator) ms(from, to int) time.Duration {
	return time.Duration(from+g.r.IntN(to-from)) * time.Millisecond
}

func jsonLine(v map[string]any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// request is one visitor's call through the shop: every line carries the same
// trace_id, and the edge writes its line last, as an access log does.
func (g *generator) request(minute int) {
	trace := fmt.Sprintf("%016x%016x", g.r.Uint64(), g.r.Uint64())
	n := g.r.IntN(60)
	user, ip := fmt.Sprintf("u-%d", 1001+n), fmt.Sprintf("203.0.113.%d", 10+n)
	tier := tiers[n%len(tiers)]
	base := func(extra map[string]any) map[string]any {
		f := map[string]any{"trace_id": trace, "user_id": user, "client_ip": ip}
		for k, v := range extra {
			f[k] = v
		}
		return f
	}
	begin := g.ms(0, 1000)
	now := begin + g.ms(2, 15)
	method, path, status := "GET", fmt.Sprintf("/api/items/%d", g.r.IntN(400)), 200
	level := "info"

	switch k := g.r.IntN(100); {
	case k < 50: // browse
		now += g.ms(5, 60)
		if g.r.IntN(12) == 0 {
			status, level = 404, "warn"
		}
	case k < 72: // search, sometimes slow
		path = "/api/search?q=" + []string{"lamp", "chair", "desk", "чайник"}[g.r.IntN(4)]
		took := g.ms(20, 250)
		if minute >= lockFrom && minute < lockTo {
			took += g.ms(900, 2500)
		}
		now += took
		if took > 500*time.Millisecond {
			g.slowQuery(now, trace, took, "SELECT * FROM items WHERE name ILIKE $1 ORDER BY rank LIMIT 50")
		}
	default: // checkout
		method, path = "POST", "/api/checkout"
		status, level, now = g.checkout(minute, now, trace, user, tier, base)
	}

	took := (now - begin).Milliseconds()
	f := base(map[string]any{"status": status, "duration_ms": took})
	g.add(now, "gateway", "shop", level, fmt.Sprintf(
		"level=%s msg=\"request completed\" method=%s path=%q status=%d duration_ms=%d user_id=%s trace_id=%s",
		level, method, path, status, took, user, trace), f)
	edge := now + g.ms(1, 4)
	g.add(edge, "edge", "infra", level, fmt.Sprintf(
		"%s - - [%s] \"%s %s HTTP/2.0\" %d %d \"https://shop.example/\" %q rt=%.3f trace_id=%s",
		ip, g.start.Add(edge).Format("02/Jan/2006:15:04:05 -0700"), method, path, status, 180+g.r.IntN(9000),
		agents[n%len(agents)], (edge-begin).Seconds(), trace), f)
}

func (g *generator) checkout(minute int, now time.Duration, trace, user, tier string, base func(map[string]any) map[string]any) (status int, level string, end time.Duration) {
	order := fmt.Sprintf("ord-%d-%d", g.sec%1000000, len(g.events))
	version := fmt.Sprintf("2.%d.0", g.sec/3600%100)
	sku, qty := fmt.Sprintf("SKU-%03d", g.r.IntN(80)), 1+g.r.IntN(4)
	total := float64(500+g.r.IntN(40000)) / 100
	f := func(extra map[string]any) map[string]any {
		if extra == nil {
			extra = map[string]any{}
		}
		extra["order_id"] = order
		return base(extra)
	}
	orderLine := func(level, msg string, extra map[string]any) {
		v := map[string]any{"level": level, "msg": msg, "order_id": order, "trace_id": trace, "version": version,
			"user": map[string]any{"id": user, "tier": tier}, "total": total, "currency": "EUR"}
		for k, e := range extra {
			v[k] = e
		}
		g.add(now, "orders", "shop", level, jsonLine(v), f(map[string]any{"version": version}))
	}

	orderLine("info", "order received", map[string]any{"items": qty})

	now += g.ms(5, 40)
	if minute >= lockFrom && minute < lockTo {
		wait := g.ms(1200, 4000)
		now += wait
		g.slowQuery(now, trace, wait, "UPDATE stock SET reserved = reserved + $1 WHERE sku = $2")
		if g.r.IntN(4) == 0 {
			g.add(now, "postgres", "infra", "error", fmt.Sprintf(
				"ERROR:  deadlock detected\nDETAIL:  Process %d waits for ShareLock on transaction %d; blocked by process %d.\nHINT:  See server log for query details. /* trace_id=%s */",
				100+g.r.IntN(900), 7000000+g.sec%100000, 100+g.r.IntN(900), trace), f(nil))
			orderLine("error", "stock reservation failed", map[string]any{"reason": "deadlock"})
			return 500, "error", now + g.ms(2, 9)
		}
	}
	left := g.r.IntN(120)
	stock := "info"
	if left < 5 {
		stock = "warn"
	}
	g.add(now, "inventory", "shop", stock, fmt.Sprintf(
		"level=%s msg=\"stock reserved\" sku=%s qty=%d left=%d order_id=%s trace_id=%s", stock, sku, qty, left, order, trace), f(nil))

	now += g.ms(40, 300)
	card := fmt.Sprintf("**** **** **** %04d", g.r.IntN(10000))
	failing := minute >= paymentsFrom && minute < paymentsTo && g.r.IntN(3) > 0
	switch {
	case failing:
		for attempt := 1; attempt <= 2; attempt++ {
			now += g.ms(900, 1500)
			g.add(now, "payments", "shop", "warn", jsonLine(map[string]any{"level": "warn", "msg": "provider timeout, retrying",
				"provider": "acquirer-eu", "attempt": attempt, "order_id": order, "trace_id": trace}), f(nil))
		}
		now += g.ms(5, 30)
		g.add(now, "payments", "shop", "error", fmt.Sprintf(
			"java.net.SocketTimeoutException: acquirer-eu did not answer in 1500 ms order_id=%s trace_id=%s\n"+
				"\tat shop.payments.AcquirerClient.charge(AcquirerClient.java:118)\n"+
				"\tat shop.payments.ChargeService.run(ChargeService.java:64)\n"+
				"\tat java.base/java.lang.Thread.run(Thread.java:1583)", order, trace), f(nil))
		orderLine("error", "payment failed", map[string]any{"reason": "provider_timeout"})
		return 502, "error", now + g.ms(2, 9)
	case g.r.IntN(15) == 0:
		g.add(now, "payments", "shop", "warn", jsonLine(map[string]any{"level": "warn", "msg": "charge declined", "code": "insufficient_funds",
			"card": card, "amount": total, "order_id": order, "trace_id": trace}), f(nil))
		return 402, "warn", now + g.ms(2, 9)
	}
	g.add(now, "payments", "shop", "info", jsonLine(map[string]any{"level": "info", "msg": "charge approved", "provider": "acquirer-eu",
		"card": card, "amount": total, "order_id": order, "trace_id": trace}), f(nil))
	// the payment leaves a record only the security stream holds.
	g.add(now+time.Millisecond, "auth", "security", "info", fmt.Sprintf(
		"event=payment_token_used user_id=%s order_id=%s trace_id=%s", user, order, trace), f(nil))
	now += g.ms(3, 20)
	orderLine("info", "order paid", nil)
	g.add(now+g.ms(200, 2500), "notifications", "shop", "info", fmt.Sprintf(
		"level=info msg=\"письмо отправлено\" template=order_paid lang=ru user_id=%s order_id=%s trace_id=%s", user, order, trace), f(nil))
	return 201, "info", now + g.ms(2, 9)
}

func (g *generator) slowQuery(at time.Duration, trace string, took time.Duration, sql string) {
	g.add(at, "postgres", "infra", "warn", fmt.Sprintf("LOG:  duration: %.3f ms  statement: %s /* trace_id=%s */",
		float64(took.Microseconds())/1000, sql, trace), map[string]any{"trace_id": trace, "duration_ms": took.Milliseconds()})
}

// background is what happens without a visitor: health checks, logins, the
// hourly deploy, the password guessing and the odd lines.
func (g *generator) background(minute, second int) {
	if second%10 == 0 {
		g.add(g.ms(0, 900), "gateway", "shop", "debug", "level=debug msg=\"health check\" path=/healthz status=200", nil)
	}
	if second%15 == 7 {
		n := g.r.IntN(60)
		user, ip := fmt.Sprintf("u-%d", 1001+n), fmt.Sprintf("203.0.113.%d", 10+n)
		g.login(g.ms(0, 900), user, ip, g.r.IntN(10) > 0)
	}
	if minute == deployMinute && second < 2 {
		version := fmt.Sprintf("2.%d.0", g.sec/3600%100)
		g.add(g.ms(0, 900), "orders", "shop", "info", jsonLine(map[string]any{"level": "info", "msg": "service started",
			"version": version, "replica": second + 1}), map[string]any{"version": version})
	}
	if minute >= bruteForceFrom && minute < bruteForceTo {
		g.login(g.ms(0, 400), fmt.Sprintf("u-%d", 1001+g.r.IntN(60)), attackerIP, false)
		g.login(g.ms(400, 900), attackedUser, attackerIP, false)
	}
	if minute == bruteForceTo && second == 5 {
		f := map[string]any{"user_id": attackedUser, "client_ip": attackerIP}
		g.login(0, attackedUser, attackerIP, true)
		g.add(3*time.Second, "auth", "security", "warn", fmt.Sprintf("event=password_changed user_id=%s client_ip=%s", attackedUser, attackerIP), f)
		g.add(6*time.Second, "auth", "security", "critical", fmt.Sprintf("event=role_granted role=shop-admin user_id=%s by=%s client_ip=%s", attackedUser, attackedUser, attackerIP), f)
	}
	if second == 33 {
		g.add(g.ms(0, 900), "oddities", "shop", "info", odd[(g.sec/60)%int64(len(odd))], nil)
		g.events[len(g.events)-1].env = "staging"
	}
}

func (g *generator) login(at time.Duration, user, ip string, ok bool) {
	level, result := "info", "success"
	if !ok {
		level, result = "warn", "bad_password"
	}
	g.add(at, "auth", "security", level, fmt.Sprintf("event=login result=%s user_id=%s client_ip=%s", result, user, ip),
		map[string]any{"user_id": user, "client_ip": ip})
}
