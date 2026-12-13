package lokiapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"

	"grayloki/internal/graylog"
	"grayloki/internal/identity"
	"grayloki/internal/logql"
	"grayloki/internal/lokiapi/wire"
	"grayloki/internal/translate"
)

// TailOptions configures the tail endpoint: the query options of
// RegisterQuery, the Graylog poll interval (GRAYLOKI_TAIL_POLL) and how far
// before the newest row each poll searches again for rows indexed late
// (GRAYLOKI_TAIL_LATENESS).
type TailOptions struct {
	QueryOptions
	Poll     time.Duration
	Lateness time.Duration
}

const (
	// tailMaxLifetime caps a socket's life whatever the token's expiry;
	// grafana reconnects with a fresh token.
	tailMaxLifetime = 10 * time.Minute
	// tailMaxDelay is loki's bound on delay_for, in seconds.
	tailMaxDelay = 5
	// tailWriteTimeout bounds one frame write to a slow client.
	tailWriteTimeout = 10 * time.Second
	// tailMaxDropped is loki's maxDroppedEntriesPerTailResponse.
	tailMaxDropped = 1000
)

var (
	errTailExpired  = errors.New("id token expired")
	errTailShutdown = errors.New("server shutting down")
	errTailWrite    = errors.New("write tail frame")
)

// tailLostRowsError reports rows that were never read, from a millisecond that
// filled the Graylog result window or from a range Graylog skipped; the socket
// closes with it. The reason stays short: a close reason holds 123 bytes.
type tailLostRowsError struct {
	reason string
}

func (e *tailLostRowsError) Error() string {
	return "tail lost rows: " + e.reason
}

// Tails serves /loki/api/v1/tail and tracks its sockets: when the context
// given to RegisterTail ends, every socket closes with going-away.
type Tails struct {
	api      *queryAPI
	poll     time.Duration
	lateness time.Duration
	ctx      context.Context

	mu      sync.Mutex
	waiting bool // Wait was called; no socket is added after it
	sockets sync.WaitGroup
}

// RegisterTail registers the tail WebSocket on mux. ctx is the server's
// lifetime: once it ends, open sockets close with going-away and new upgrades
// are refused; Wait then waits for the sockets to finish.
func RegisterTail(ctx context.Context, mux *http.ServeMux, client *graylog.Client, opts TailOptions) *Tails {
	t := &Tails{api: newQueryAPI(client, opts.QueryOptions), poll: opts.Poll, lateness: max(opts.Lateness, 0), ctx: ctx}
	if t.poll <= 0 {
		t.poll = time.Second
	}
	mux.HandleFunc("GET /loki/api/v1/tail", t.serve)
	return t
}

// Wait blocks until every socket has been closed or ctx ends. Call it after
// the context given to RegisterTail has ended, since http.Server.Shutdown does
// not wait for hijacked connections.
func (t *Tails) Wait(ctx context.Context) error {
	t.mu.Lock()
	t.waiting = true
	t.mu.Unlock()
	done := make(chan struct{})
	go func() {
		t.sockets.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("tail sockets still open: %w", ctx.Err())
	}
}

// track counts a socket unless the server is stopping.
func (t *Tails) track() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.waiting || t.ctx.Err() != nil {
		return false
	}
	t.sockets.Add(1)
	return true
}

// tailRequest holds the tail parameters, read as loki reads them.
type tailRequest struct {
	selector *logql.LogSelectorExpr
	limit    int
	start    time.Time
	delay    time.Duration
}

func parseTailRequest(form url.Values, now time.Time) (tailRequest, error) {
	expr, err := logql.ParseExpr(form.Get("query"))
	if err != nil {
		return tailRequest{}, err
	}
	selector, ok := expr.(*logql.LogSelectorExpr)
	if !ok {
		// loki answers 101 and then closes with this reason; grayloki refuses before the upgrade.
		return tailRequest{}, &queryParamError{msg: "only log selector is supported"}
	}
	common, err := parseQueryCommon(form)
	if err != nil {
		return tailRequest{}, err
	}
	req := tailRequest{selector: selector, limit: common.limit}
	if req.start, err = parseQueryTime(form.Get("start"), now.Add(-time.Hour)); err != nil {
		return tailRequest{}, err
	}
	if raw := form.Get("delay_for"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return tailRequest{}, &queryParamError{msg: fmt.Sprintf("cannot parse %q to a valid delay_for", raw)}
		}
		if n > tailMaxDelay {
			return tailRequest{}, &queryParamError{msg: fmt.Sprintf("delay_for can't be greater than %d", tailMaxDelay)}
		}
		req.delay = time.Duration(n) * time.Second
	}
	return req, nil
}

// serve checks the request, plans the query as the user and only then
// upgrades, so that client and Graylog errors stay plain HTTP answers.
func (t *Tails) serve(w http.ResponseWriter, r *http.Request) {
	principal, ok := identity.FromContext(r.Context())
	if !ok {
		t.api.writeQueryError(w, r, graylog.ErrUnauthenticated)
		return
	}
	now := t.api.now()
	req, err := parseTailRequest(r.URL.Query(), now)
	if err != nil {
		t.api.writeQueryError(w, r, err)
		return
	}
	s := &tailSession{
		api:      t.api,
		login:    principal.Login,
		req:      req,
		flags:    wire.ParseEncodingFlags(r.Header.Get(wire.EncodingFlagsHeader)),
		lateness: t.lateness,
	}
	model, plan, err := s.plan(r.Context())
	if err != nil {
		t.api.writeQueryError(w, r, err)
		return
	}
	expires := now.Add(tailMaxLifetime)
	if principal.Expires.Before(expires) {
		expires = principal.Expires
	}
	if !t.api.now().Before(expires) {
		// the token expired while the query was planned: no socket for it.
		t.api.writeQueryError(w, r, graylog.ErrUnauthenticated)
		return
	}
	if !t.track() {
		if werr := wire.WriteError(w, http.StatusServiceUnavailable, errTailShutdown.Error()); werr != nil {
			t.api.logger.DebugContext(r.Context(), "write tail error", "error", werr)
		}
		return
	}
	defer t.sockets.Done()
	// grayloki authenticates by headers a browser cannot set cross-origin, so the
	// origin check adds nothing; loki skips it as well.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		t.api.logger.DebugContext(r.Context(), "tail upgrade failed", "error", err)
		return
	}
	defer conn.CloseNow()

	// the session context ends when the peer closes, at token expiry and at
	// server shutdown; it bounds every Graylog call and every frame write.
	workCtx, cancel := context.WithCancelCause(conn.CloseRead(r.Context()))
	defer cancel(nil)
	// planning and the upgrade took time; the timer counts from now.
	expiry := time.AfterFunc(expires.Sub(t.api.now()), func() { cancel(errTailExpired) })
	defer expiry.Stop()
	stopShutdown := context.AfterFunc(t.ctx, func() { cancel(errTailShutdown) })
	defer stopShutdown()

	err = t.stream(workCtx, conn, s, model, plan)
	var lost *tailLostRowsError
	switch cause := context.Cause(workCtx); {
	case errors.Is(cause, errTailExpired):
		conn.Close(websocket.StatusNormalClosure, cause.Error())
	case errors.Is(cause, errTailShutdown):
		conn.Close(websocket.StatusGoingAway, cause.Error())
	case workCtx.Err() != nil:
		// the peer is gone; CloseNow drops the connection.
	case errors.Is(err, errTailWrite):
		// a slow or vanished client; the write already closed the connection.
		t.api.logger.DebugContext(r.Context(), "tail write failed", "login", principal.Login, "error", err)
	case errors.Is(err, graylog.ErrUnauthenticated):
		conn.Close(websocket.StatusPolicyViolation, "unauthorized")
	case errors.As(err, &lost):
		t.api.logger.WarnContext(r.Context(), "tail closed", "login", principal.Login, "error", err)
		conn.Close(websocket.StatusInternalError, lost.Error())
	case err != nil:
		t.api.logger.ErrorContext(r.Context(), "tail failed", "login", principal.Login, "error", err)
		conn.Close(websocket.StatusInternalError, "upstream request failed")
	}
}

// stream sends the backlog, then polls until ctx ends or an error occurs. A
// frame read before a lost-rows error is still sent.
func (t *Tails) stream(ctx context.Context, conn *websocket.Conn, s *tailSession, model translate.Model, plan translate.Plan) error {
	frame, err := s.backlog(ctx, model, plan)
	ticker := time.NewTicker(t.poll)
	defer ticker.Stop()
	for {
		if frame != nil {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			if werr := writeTailFrame(ctx, conn, frame); werr != nil {
				return werr
			}
		}
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		frame, err = s.poll(ctx)
	}
}

func writeTailFrame(ctx context.Context, conn *websocket.Conn, frame *wire.TailResponse) error {
	payload, err := json.Marshal(frame)
	if err != nil {
		return fmt.Errorf("encode tail frame: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, tailWriteTimeout)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, payload); err != nil {
		return fmt.Errorf("%w: %w", errTailWrite, err)
	}
	return nil
}

// tailSession is the state of one socket: the user, the request and the
// cursor, the millisecond of the newest Graylog row scanned so far. A poll
// starts lateness before the cursor, so a row indexed after newer ones is still
// found while its timestamp is within lateness of the cursor, and skips the
// ids it scanned before, kept with their millisecond while a poll can return
// them; every row is sent once however polls split or revisit a millisecond.
// After every scan the ids kept are capped, see capSeen.
type tailSession struct {
	api      *queryAPI
	login    string
	req      tailRequest
	flags    []string
	lateness time.Duration

	cursor time.Time
	// floor is the earliest millisecond a poll reads: the start, the
	// millisecond the backlog's entry limit ended in, just past the row a
	// backlog stopped at before reading every row, or the millisecond after
	// the newest one capSeen forgot.
	floor time.Time
	// through is the instant Graylog has searched through: the end of the
	// backlog or of the last complete poll, the cursor after a poll that
	// stopped early.
	through time.Time
	seen    map[string]time.Time
}

// plan reads the user's streams and fields and plans the selector; it runs on
// every poll, as nothing but sessions is cached per user.
func (s *tailSession) plan(ctx context.Context) (translate.Model, translate.Plan, error) {
	model, err := s.api.userModel(ctx, s.login)
	if err != nil {
		return model, translate.Plan{}, err
	}
	plan, err := model.Plan(s.req.selector)
	return model, plan, err
}

// backlog is loki's first frame: the newest limit entries since start, oldest
// first. It sets the cursor; the frame is nil when nothing matched.
func (s *tailSession) backlog(ctx context.Context, model translate.Model, plan translate.Plan) (*wire.TailResponse, error) {
	s.cursor = queryCeilMillis(s.req.start)
	s.floor = s.cursor
	s.through = s.cursor
	s.seen = map[string]time.Time{}
	if plan.Empty {
		return nil, nil
	}
	end := queryCeilMillis(s.api.now().Add(-s.req.delay))
	var entries []translate.Entry
	stop, err := s.scan(ctx, model, plan, s.cursor, end, false, func(entry *translate.Entry) bool {
		entries = append(entries, *entry)
		return len(entries) < s.req.limit
	})
	if !tailLostRows(err) {
		return nil, err
	}
	if stop.After(s.floor) {
		// the older rows left unread are not new; polls never read them.
		s.floor = stop
	}
	slices.Reverse(entries)
	return s.frame(entries, nil), err
}

// poll reads the rows from the cursor to now less delay_for; past limit, the
// matches become dropped entries.
func (s *tailSession) poll(ctx context.Context) (*wire.TailResponse, error) {
	model, plan, err := s.plan(ctx)
	if err != nil || plan.Empty {
		return nil, err
	}
	end := queryCeilMillis(s.api.now().Add(-s.req.delay))
	if !s.cursor.Before(end) {
		return nil, nil
	}
	from := s.cursor.Add(-s.lateness)
	if from.Before(s.floor) {
		from = s.floor
	}
	var (
		entries []translate.Entry
		dropped []wire.DroppedEntry
	)
	_, err = s.scan(ctx, model, plan, from, end, true, func(entry *translate.Entry) bool {
		if len(entries) < s.req.limit {
			entries = append(entries, *entry)
		} else if len(dropped) < tailMaxDropped {
			dropped = append(dropped, wire.DroppedEntry{TimestampNanos: entry.TimestampNanos, Labels: entry.Labels})
		}
		return true
	})
	if !tailLostRows(err) {
		return nil, err
	}
	return s.frame(entries, dropped), err
}

// tailLostRows reports whether a scan read what it could: no error, or only
// the loss of a saturated millisecond, which the rows read are sent before.
func tailLostRows(err error) bool {
	var lost *tailLostRowsError
	return err == nil || errors.As(err, &lost)
}

// scan runs one Graylog scan of [from, end), moves the cursor over every new
// row and passes each new row that matches the plan to visit. Rows scanned
// before are skipped, and ids older than from are forgotten, as no search
// returns them again. GRAYLOKI_SCAN_LIMIT counts new rows only; a scan that
// reaches it stops, and the next poll resumes from the cursor.
//
// When visit returns false, the scan reads the rest of that row's millisecond
// into seen without passing it on, and stops at the first older row; that test
// comes before the plan, which would drop the older rows unseen.
//
// The result is the millisecond a backlog's polls start at, zero when the scan
// read every row: the millisecond visit stopped in, one past the millisecond
// the scan limit stopped in, whose remaining rows are unread. A millisecond
// that fills the Graylog result window is a tailLostRowsError, unless it is
// older than the one visit stopped in, as is a poll whose search skipped a
// range, see tailGap. A stream that is no longer
// readable reads as no rows.
func (s *tailSession) scan(ctx context.Context, model translate.Model, plan translate.Plan, from, end time.Time, forward bool, visit func(*translate.Entry) bool) (floor time.Time, err error) {
	maps.DeleteFunc(s.seen, func(_ string, at time.Time) bool { return at.Before(from) })
	search := graylog.MessagesRequest{
		Query:     plan.Query,
		Streams:   plan.Streams,
		Timerange: graylog.Timerange{From: from, To: end},
	}
	limit := s.api.limits.ScanLimit
	budget := &queryBudget{}
	if limit > 0 {
		// each id seen in the range can be returned once more; capSeen bounds them.
		budget.limit = limit + len(s.seen)
	}
	fresh := 0
	var last, hold time.Time
	result, err := s.api.scanMessages(ctx, s.login, model, search, forward, budget, func(entry *translate.Entry) (bool, error) {
		// the id is read before the pipeline can drop it.
		at, id := tailRowKey(entry)
		if _, ok := s.seen[id]; ok {
			return true, nil
		}
		if !hold.IsZero() {
			if at.Before(hold) {
				floor = hold
				return false, nil
			}
			s.advance(at, id)
			return true, nil
		}
		if limit > 0 && fresh == limit {
			floor = at.Add(time.Millisecond)
			return false, nil
		}
		fresh++
		last = at
		s.advance(at, id)
		if !plan.Apply(entry) {
			return true, nil
		}
		queryMoveDetectedLevel(entry)
		if !visit(entry) {
			hold = at
		}
		return true, nil
	})
	s.capSeen()
	switch {
	case floor.IsZero() && result.exceeded && !last.IsZero():
		// the pager's budget ended the scan before visit saw the next row.
		floor = last.Add(time.Millisecond)
	case floor.IsZero() && !hold.IsZero():
		floor = hold
	}
	switch {
	case errors.Is(err, graylog.ErrForbidden):
		return time.Time{}, nil
	case err != nil:
		return floor, err
	}
	// a search can end early, and start late; only the late start can skip rows.
	searched, through := end, s.through
	if result.narrowed && result.effective.To.Before(end) {
		searched = result.effective.To
	}
	if forward && !floor.IsZero() {
		searched = s.cursor
	}
	// a poll that stopped early may have left late rows unread before the
	// previous instant, so this can move back.
	s.through = searched
	switch {
	// a backlog that ended in hold wants no row of an older millisecond.
	case result.truncated && !result.saturated.Before(hold):
		return floor, &tailLostRowsError{reason: fmt.Sprintf("more than %d messages share one millisecond", s.api.tieWindow)}
	case !result.narrowed:
	case forward && result.effective.From.After(through):
		return floor, tailGap(through, result.effective.From)
	case !forward && hold.IsZero():
		s.api.logger.WarnContext(ctx, "tail backlog narrowed by graylog", "login", s.login, "from", result.effective.From, "to", result.effective.To)
	}
	return floor, nil
}

// tailGap is the loss of the rows Graylog did not search between two instants.
func tailGap(from, to time.Time) error {
	return &tailLostRowsError{reason: fmt.Sprintf("Graylog skipped %s to %s", from.UTC().Format(time.RFC3339Nano), to.UTC().Format(time.RFC3339Nano))}
}

// capSeen bounds the ids a poll reads again. It keeps the newest ids that fit
// in the scan limit or the Graylog result window, whichever is smaller, always
// whole milliseconds: the cursor's millisecond whatever its size, and every
// older one only if it fits with the newer ones. A millisecond cut off is
// forgotten whole and the floor rises to the millisecond after the newest one
// forgotten, so no poll reads an id it forgot; rows older than the floor that
// are indexed late are not sent.
func (s *tailSession) capSeen() {
	keep := s.api.tieWindow
	if limit := s.api.limits.ScanLimit; limit > 0 {
		keep = min(keep, limit)
	}
	if len(s.seen) <= keep {
		return
	}
	ats := slices.SortedFunc(maps.Values(s.seen), time.Time.Compare)
	i := len(ats) - keep
	for i < len(ats) && ats[i-1].Equal(ats[i]) {
		i++
	}
	if i == len(ats) {
		// the cursor's millisecond alone exceeds the cap; forget those before it.
		for i > 0 && !ats[i-1].Before(s.cursor) {
			i--
		}
		if i == 0 {
			return
		}
	}
	oldest := ats[i-1].Add(time.Millisecond)
	maps.DeleteFunc(s.seen, func(_ string, at time.Time) bool { return at.Before(oldest) })
	if oldest.After(s.floor) {
		s.floor = oldest
	}
}

// tailRowKey is a row's millisecond and its Graylog message id.
func tailRowKey(entry *translate.Entry) (time.Time, string) {
	at := time.Unix(0, entry.TimestampNanos).Truncate(time.Millisecond)
	id := entry.StructuredMetadata["graylog_message_id"]
	if id == "" {
		id = strconv.FormatInt(entry.TimestampNanos, 10) + "\x00" + entry.Line
	}
	return at, id
}

// advance records a new row and moves the cursor over it; a row older than
// the cursor, met by the backward backlog scan or indexed late, leaves the
// cursor as it is.
func (s *tailSession) advance(at time.Time, id string) {
	s.seen[id] = at
	if at.After(s.cursor) {
		s.cursor = at
	}
}

// frame groups entries into streams by label set, keeping their order; it is
// nil when there is nothing to send.
func (s *tailSession) frame(entries []translate.Entry, dropped []wire.DroppedEntry) *wire.TailResponse {
	if len(entries) == 0 && len(dropped) == 0 {
		return nil
	}
	var (
		streams []wire.Stream
		byKey   = map[string]int{}
	)
	for _, entry := range entries {
		key := queryLabelsKey(entry.Labels)
		i, ok := byKey[key]
		if !ok {
			i = len(streams)
			byKey[key] = i
			streams = append(streams, wire.Stream{Labels: entry.Labels})
		}
		streams[i].Entries = append(streams[i].Entries, entry.Entry)
	}
	frame := wire.NewTailResponse(streams, dropped, s.flags)
	return &frame
}
