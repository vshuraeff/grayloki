# grayloki design contract

grayloki is an HTTP service that speaks the Loki read API to Grafana and answers from Graylog, querying Graylog as the Grafana user so Graylog's stream permissions decide what the user sees. This file is the shared contract for implementation units; a change to it is a new decision, not an edit in passing. Evidence behind each decision is in `docs/research/2026-12-10-options.md` and the lab stand (`lab/`).

Versions the contract was checked against (2026-12-10): Grafana 13.3.3 with Loki datasource plugin 13.2.6 and Logs Drilldown 3.3.0, Loki 3.7.11 (wire oracle), Graylog 7.2.3 open edition.

## Module and packages

Go module `grayloki`, `go 1.27`, standard library first. A third-party import needs a stated reason in its unit (the tail unit may add a WebSocket library).

| Package | Owns |
| --- | --- |
| `cmd/grayloki` | composition root: config, wiring, `http.Server`, signal handling |
| `internal/config` | environment parsing and validation (table below) |
| `internal/logql` | own LogQL lexer, parser and AST; no Loki code |
| `internal/identity` | workload secret check, `X-Grafana-Id` verification, `Principal` |
| `internal/graylog` | Graylog REST client and per-user session broker |
| `internal/translate` | label model, LogQL selector to Graylog plan, residual pipeline evaluator |
| `internal/engine` | metric query evaluation over bucketed counts |
| `internal/lokiapi` | HTTP handlers and Loki wire encoders (`internal/lokiapi/wire`) |
| `parity/` | separate Go module (`grayloki/parity`) comparing `internal/logql` with `github.com/grafana/loki/v3/pkg/logql/syntax` v3.7.11; test-only, never imported by the main module |
| `e2e/` | build tag `e2e`: black-box tests against the lab stand |

The main module never depends on `github.com/grafana/loki`; Loki's parser is AGPL-3.0 and is used only inside `parity/` as a test oracle. `parity/go.mod` needs `replace grayloki => ../` and Loki's replace block (Loki's `pkg/push => ./pkg/push` line dropped):

```text
replace (
	github.com/Azure/azure-sdk-for-go => github.com/Azure/azure-sdk-for-go v68.0.0+incompatible
	github.com/Azure/azure-storage-blob-go => github.com/MasslessParticle/azure-storage-blob-go v0.14.1-0.20240322194317-344980fda573
	github.com/gocql/gocql => github.com/grafana/gocql v0.0.0-20200605141915-ba5dc39ece85
	github.com/grafana/regexp => github.com/grafana/regexp v0.0.0-20250905093917-f7b3be9d1853
	github.com/hashicorp/memberlist => github.com/grafana/memberlist v0.3.1-0.20260921102813-8c522db348af
	github.com/influxdata/go-syslog/v3 => github.com/leodido/go-syslog/v4 v4.6.0
	github.com/thanos-io/objstore => github.com/grafana/objstore v0.0.0-20250728171719-b5d3b766d1b0
)
```

## Identity (fail closed)

Every request, the tail upgrade included, passes these checks in order; any failure is `401` with a plain-text body and no Graylog call:

1. Workload header (default `X-Grayloki-Workload`) equals the configured secret, compared in constant time. Grafana sends it from the datasource's `jsonData.httpHeaderName1` / `secureJsonData.httpHeaderValue1` (observed on query, resource and tail paths).
2. `X-Grafana-Id` is a compact JWS, `alg=ES256`, `kid` found in the JWKS fetched from `<grafana>/api/signing-keys/keys` (cache keys; refetch at most once per minute on an unknown `kid`). `iss` equals the configured issuer (Grafana `root_url`), `aud` equals the configured audience (`org:<id>`), `exp` in the future with at most 30 s skew, `type` equals `user`.
3. External `authenticatedBy` values must match an allowed method exactly (default `ldap`). Missing, empty, `password` and `local` methods require explicit `local` mode and an exact binding of signed Grafana `identifier` (user UID) to `username`. A local user can change their login. A login alone cannot authorize a local account. See [authentication](authentication.md).
4. `username` is not in the deny list (default `admin`).

`Principal{Subject, Login, Email, Org, AuthenticatedBy}`; `Login` is the Graylog username. `X-Grafana-User` is never trusted. Requests without a user (alert evaluation sends only `FromAlert` and `X-Rule-*`) are rejected.

Deployment note: Grafana accounts that should reach grayloki must be directory accounts without a local password, that is, created by their first LDAP login. A pre-existing local Grafana account that is linked to LDAP later keeps its local login state: by the Grafana 13.3.3 source (`pkg/services/authn/clients/password.go`, `session.go`; not exercised), Grafana tries the local password when the LDAP login fails and takes the method of every browser session from the account's stored external association, so its browser sessions may carry `ldap` whichever password opened them.

## Graylog access

- Session broker: `GET /api/system/sessions` with header `Remote-User: <login>` and `X-Requested-By: grayloki`; a response with `is_valid=false` is an authentication failure (`401`). Use `Authorization: Basic base64(<session_id>:session)` afterwards. Cache sessions per login; on a `401` from Graylog drop the cached session and retry once. Permission changes take effect on the existing session (observed: revoking bob's audit share changed his next query on the same session), so no permission-based invalidation is needed.
- Restrict Graylog `trusted_proxies` to the individual addresses of grayloki and any explicitly configured [web SSO proxy](authentication.md#graylog-open-sso-with-oauth2-proxy). Both use the same username header, default `Remote-User`. In the lab, call Graylog by IPv4 (`172.31.77.10`): the name resolved to IPv6 and was refused.
- Endpoints (shapes observed on 7.2.3):
  - `POST /api/search/messages`: `{query, streams?, timerange:{type:"absolute", from, to}, sort, sort_order, from, size, fields}` returns `{schema:[{column_type, type, field, name}], datarows:[[...]], metadata:{effective_timerange}}`.
  - `POST /api/search/aggregate`: `{query, streams?, timerange, group_by:[{field, timeunit?|limit?}], metrics:[{function, field?}]}` with the same response shape. `timeunit` down to `1s` works and zero-fills buckets (3581 rows for one hour); grouping by `timestamp` and a field in one call works; `limit` caps field groups.
  - `GET /api/streams` returns only streams the user can read; `GET /api/views/fields` is stream-scoped. Never use `/api/system/fields`.
  - Omitting `streams` searches every readable stream. Naming an unreadable stream returns `403` ("The search is referencing at least one stream you are not permitted to see"); grayloki maps it to an empty result, never to an error that names the stream.
- The `streams` field of a message lists stream titles; streams the user cannot read appear as `""` (observed for a message in `app` and the restricted `app-errors`). Empty entries are dropped and never counted.

## Label model

A Graylog message becomes one Loki entry: line = `message`, timestamp = `timestamp` (ns), stream labels and structured metadata as follows.

| Loki name | Source | Kind |
| --- | --- | --- |
| `service_name` | field `GRAYLOKI_SERVICE_FIELD` (default `source`); `unknown_service` without it, as in Loki | stream label |
| `level`, alias `detected_level` | syslog `level`: 0-2 `critical`, 3 `error`, 4 `warn`, 5-6 `info`, 7 `debug`; a text level by its name in any case; missing or anything else `unknown`, with the value kept in `graylog_level` | stream label |
| `host` | `source` in lower case, as Graylog indexes it; a different original is kept in `graylog_source` | stream label |
| each of `GRAYLOKI_LABEL_FIELDS` | the field of that name | stream label |
| `graylog_stream` | readable stream titles | selector-only pseudo-label: usable in `{graylog_stream="app"}` and listed by label endpoints, translated to the `streams` parameter by title among `GET /api/streams`; never emitted on an entry |
| `graylog_streams` | readable stream titles joined with `,` | structured metadata |
| `graylog_message_id` | `gl2_message_id` | structured metadata |
| other fields, `full_message` included | except `message`, `timestamp`, `streams`, `gl2_*`, and those used as labels | structured metadata |

Label names are sanitized to `[a-zA-Z_][a-zA-Z0-9_]*`. A field whose name is taken by a label gets the suffix `_extracted`; fields that become the same name get `_2`, `_3` and so on. A list is shown as JSON, and a filter on it matches when one of its elements does (`!=`, `!~` when all do), also for numbers. A message appears once regardless of how many streams hold it.

## Translation contract

`translate.Plan{Query, Count string; Streams []string; Exact, Empty bool}`. `Query` selects at least every matching row and the evaluator decides each of them. When `Exact` is set, `Count` selects exactly the matching rows, so an aggregate needs no rows. Both are needed because the index and a row can differ: a `long` field that received `499.5` holds 499 in the index and 499.5 in the row.

- Stream-selector matchers read stream labels only (never structured metadata or parsed labels). On keyword fields equality, missing values and regular expressions made of literals, alternatives and a final `.*` or `.+` become exact Lucene clauses; another regular expression pushes `_exists_:field` when it cannot match the empty string, and the rows decide. Numeric fields take equality and comparisons. A field with different types across index sets, or one of two fields that share a label name, is decided by the rows. A `graylog_stream` matcher becomes `Streams`; no readable stream matching it means an empty result without a Graylog call. Graylog's own event streams are read only when a matcher names one with `=`.
- Label filters over structured metadata are pushed by the same rules until a stage changes the labels. Filters on `service_name`, `host` and the level are still pushed after a parser, because a parsed field never replaces a label that the entry has.
- Line filters are pushed as a superset: a message that holds a run of three or more ASCII letters or digits holds an index term that contains it, so `|=` and `|~` add `message:/.*[tT][eE][xX][tT].*/` for the longest run. The analyser cuts terms at 255 characters, so `message:/.{255}/` is searched as well. This assumes an analyser that only splits and lowercases words (`standard`, the default of an index set). Set `GRAYLOKI_LINE_SEARCH=false` where an index set uses one that rewrites them, such as a stemming analyser. A filter that every line passes, such as the empty `|= ` that Grafana's query builder adds, counts as none.
- Parsers (`json`, `logfmt`), label filters, `drop`, `keep`, `line_format`, `label_format`, `decolorize` run in the residual evaluator on fetched rows with Loki 3.7.11's error rules (string filters compare a missing label to `""`, typed filters reject a missing label, a failed conversion passes and keeps the first `__error__`, `__error__=""` drops errors). `json` keeps the fields read before a syntax error. `detected_level` is emitted as structured metadata, like Loki.
- Missing fields: Graylog's messages API renders a requested missing field as `-` and aggregates group it as `(Empty Value)`; both mean an absent label. A genuine value `-` is indistinguishable in a message and is treated as absent everywhere. An aggregate tells a genuine `(Empty Value)` by the metric `count(field)`.
- Wide schemas: OpenSearch refuses a search that names too many fields (about 1700 names gave `too_complex_to_determinize`). The client splits a list above 24 KiB and reads the remaining fields by message id. Events have no `gl2_message_id` in their rows; their `id` takes its place.
- Logs path: fetch in timestamp order of the requested direction, paging by a time cursor (a page that ends inside a millisecond re-reads that whole millisecond and deduplicates on `gl2_message_id`), apply the residual, stop at the query limit or at `GRAYLOKI_SCAN_LIMIT` rows scanned; reaching the scan limit returns what matched plus a warning, not an error. More rows in one millisecond than Graylog's result window (10000) is a warning for logs and a `400` for metrics. When a search's `effective_timerange` is narrower than requested, a log query returns what it read with a warning that names the requested and the searched range of the first search Graylog shortened (later pages are not compared; a page's requested range is its own, not the query's); metric queries and the numeric metadata routes return `400` naming the same pair, as does an aggregate whose effective range differs from the requested one.
- Metric path: an aggregate counts the rows when the plan is exact, the query groups with `by` (or sums everything), and every label of the grouping is one that Graylog can group: the service, the host, the level, `graylog_stream`, and keyword or integer fields. An instant query is one total per group. A range query uses a histogram with the greatest common divisor of range, step and offset as its bucket, at least one second. Graylog's buckets are `[from,to)` and Loki's windows `(t-range,t]`, so on a grid where they meet the rows exactly on a bound are counted by a second aggregate and moved to the bucket before it.
  - Copies: Graylog stores a message once in every index set of its streams, and an aggregate counts each copy. Copies made for a stream the user cannot read are found as well, and counting them would reveal that stream. So an aggregate by `_index` and stream runs first. When it finds copies, each stream is counted only in the index set with the most of its messages, without the messages counted for another stream. Two more aggregates then compare the distinct message ids found that way with those of the whole search, in up to 500 time buckets. When they differ, the rows answer: a stream that moved to another index set has messages in both. The rows also answer when a message has no id, when Graylog refuses one of these aggregates, when the searched messages span more than 50000 pairs of index and stream, or when there are copies and the searched messages are in more than 400 readable streams. Routes that return only labels read all copies, which have the same labels.
  - Time zones: Graylog aligns buckets to the time zone of the user's profile. Buckets off the requested grid are read again at a width that divides 15 minutes.
  - Lists, and streams that share a title, are counted from rows, because a list counts once for every element.
  - Everything else takes the row path, with window membership checked before the pipeline. A parser does not force it when the query groups only by labels that every entry has and drops `__error__`, as Grafana's log volume does.
  - The start is aligned down to the step and the end up, as Loki does, so the last sample holds the newest rows. `bytes_over_time` counts the size Graylog accounted for the message, or the length of the line after `line_format` or `decolorize`. `GRAYLOKI_SCAN_LIMIT` is one budget per query across all row-backed leaves; exceeding it, or a count of groups above `GRAYLOKI_MAX_BUCKETS`, is `400` naming the limit. When there are copies, a group counts once for every index set it is read from. The answer holds at most 500 series. A query with more fails with `400`, except one from Logs Drilldown (`X-Query-Tags: Source=grafana-lokiexplore-app`): as in Loki, it gets 500 of the series and a warning. An entry carrying `__error__` fails a metric query unless the query filters it.
- Unsupported syntax is `400` with a Loki-style message, never an empty result.

## Metric engine

`engine` evaluates the metric AST over per-series bucket counts supplied through a small interface owned by `engine`. Supported: `count_over_time`, `rate`, `bytes_over_time`, `bytes_rate` (bytes from `gl2_accounted_message_size`), `absent_over_time`; vector aggregations `sum`, `count`, `avg`, `min`, `max`, `topk`, `bottomk` with `by`/`without`; scalar and vector literals; binary arithmetic and comparison operators between scalars and vectors (`vector(1)+vector(1)` is the Save & test query). Evaluation times are `start + k*step`; a range window is `(t-range, t]`. Output: matrix for range queries, vector for instant queries. Unwrapped range aggregations are rejected with `400`; a byte window holding only zero-byte entries yields `0`, an empty window no sample; `absent_over_time` labels drop `__name__` and empty equality matchers.

## HTTP surface (all under `/loki/api/v1/`)

`status/buildinfo` (report version `3.7.0`), `query_range`, `query`, `labels`, `label/{name}/values`, `series`, `index/stats`, `index/volume`, `index/volume_range`, `detected_labels`, `detected_fields`, `detected_field/{name}/values`, `patterns` (empty success), `drilldown-limits`, `tail` (WebSocket). Wire shapes follow the real Loki 3.7.11 responses captured as fixtures, including `X-Loki-Response-Encoding-Flags: categorize-labels`. Errors are plain-text bodies with Loki's status codes.

`index/stats` returns exact entry and byte totals from aggregates for exact selectors. Its `streams` count is an estimate for Grafana's query-size hints: the number of distinct sets of the labels that aggregates can group, without `host`.

`detected_fields` reports numbers with a fraction, sizes and durations as `string`: for the types `float`, `bytes` and `duration` Logs Drilldown sends `unwrap`, which grayloki does not evaluate.

Tail polls Graylog every `GRAYLOKI_TAIL_POLL` (default 1 s) from `GRAYLOKI_TAIL_LATENESS` (default 30 s) before the newest timestamp seen (the cursor), deduplicating on `gl2_message_id` against the ids seen since then, so a row that Graylog indexes after newer rows is still delivered while its timestamp is within the lateness window of the newest row; a row indexed later than that is not delivered. After every scan the ids kept are capped at the smaller of `GRAYLOKI_SCAN_LIMIT` and Graylog's result window (10000), or at the result window when the scan limit is not positive. Only whole milliseconds are kept: when there are more ids, the oldest milliseconds are forgotten and the floor, the earliest millisecond a poll reads, rises to the millisecond after the newest one forgotten, so no poll reads an id it forgot. The cursor's millisecond is kept whole even when it alone exceeds the cap (at most the result window). Under load the lateness window therefore shrinks to the newest rows that fit: with the defaults, a stream matching 5000 rows per second keeps about 2 s, not 30 s, and a row older than the floor that is indexed late is not delivered. A poll's row budget is the scan limit of new rows plus the ids kept, so at most twice the scan limit (the default 10000 allows 20000 rows) plus the ids of a cursor millisecond that alone exceeds the cap, and only a stream that fills the cap reaches it; the pager also fetches the last millisecond of each full page of 1000 rows again, so a poll can request more rows than it counts. Memory per socket is bounded by the ids kept. The scan limit counts unseen rows only, and every poll makes progress. A backlog that reaches its entry limit in one millisecond keeps reading the rest of that millisecond, records those ids without sending them and stops at the first older row, and the floor is that millisecond: rows of it that were not sent are never sent, rows older than it are never read, and a row that arrives in it afterwards is delivered once. When the scan limit ends the backlog inside a millisecond, the rest of that millisecond is unread and the floor is one millisecond past it. The session tracks the instant Graylog has searched through: the end of the backlog or of the last complete poll (earlier when Graylog cut the end), or the cursor after a poll that stopped early, which can be earlier than before, because late rows may be left unread; an empty plan or an unreadable stream does not move it. When Graylog's effective start for a poll is after that instant, rows were skipped: the poll sends what it read and the socket closes with 1011 and a reason naming the skipped range. When the effective start is not after it, only the lateness window was shortened and the poll goes on silently; the cursor of an idle stream is old, so its polls span a long range and a narrowing there is expected. A backlog that Graylog narrowed and that did not reach its entry limit logs one warning with the login and the searched range. The socket closes when the token that opened it expires (at most 10 minutes); a Graylog `401` closes it with 1008, more rows in one millisecond than the result window closes it with 1011, unless that millisecond is older than the one the backlog's entry limit ended in. A row within the lateness window is delivered on the first poll after it becomes searchable; end to end that is Graylog's indexing delay plus one poll (the lab accepts 5 s). Grafana's per-user path is the browser WebSocket through the data proxy; keep the experimental `lokiExperimentalStreaming` toggle off: its Grafana Live channel is shared between users and sends no identity headers, so grayloki answers it with `401`.

Metadata routes never fail on volume for set-valued answers (label names, values, series, detected labels come from the model, aggregates or a bounded sample); numeric answers (`index/stats`, `index/volume`, `index/volume_range`) are exact from aggregates or rows, or `400` naming the route and limit.

No response is cached across users; nothing but sessions is cached per user.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `GRAYLOKI_LISTEN` | `:3100` | listen address |
| `GRAYLOKI_GRAYLOG_URL` | required | Graylog base URL |
| `GRAYLOKI_GRAFANA_URL` | required | Grafana base URL for the JWKS |
| `GRAYLOKI_GRAFANA_ISSUER` | `GRAYLOKI_GRAFANA_URL` + `/` | expected `iss` |
| `GRAYLOKI_GRAFANA_AUDIENCE` | `org:1` | expected `aud` |
| `GRAYLOKI_WORKLOAD_HEADER` | `X-Grayloki-Workload` | header name |
| `GRAYLOKI_WORKLOAD_SECRET_FILE` | required | file holding the secret |
| `GRAYLOKI_ALLOWED_AUTH` | `ldap` | comma list of external methods and/or `local` |
| `GRAYLOKI_LOCAL_USERS` | unset | comma list of `uid=login` bindings, required exactly when local access is enabled |
| `GRAYLOKI_DENY_USERS` | `admin` | comma list |
| `GRAYLOKI_TRUSTED_HEADER` | `Remote-User` | Graylog trusted header name |
| `GRAYLOKI_SERVICE_FIELD` | `source` | field for `service_name` |
| `GRAYLOKI_LABEL_FIELDS` | empty | extra fields exposed as labels |
| `GRAYLOKI_SCAN_LIMIT` | `10000` | rows scanned per query |
| `GRAYLOKI_MAX_BUCKETS` | `50000` | groups per aggregate answer, and windows per query |
| `GRAYLOKI_LINE_SEARCH` | `true` | narrow line filters with a search over the words of `message`; `false` for index sets whose analyser rewrites words |
| `GRAYLOKI_TAIL_POLL` | `1s` | tail poll interval |
| `GRAYLOKI_TAIL_LATENESS` | `30s` | how far before the newest row each tail poll searches again for rows indexed late; `0s` or more. The ids kept for that window are capped at `GRAYLOKI_SCAN_LIMIT` (at most 10000), so under load the window is shorter and the cost per poll is bounded by about twice the scan limit plus the 10000 rows of one millisecond |

## Known limits

- Graylog searches only the index sets that the searched streams write to now. Messages that a stream left in another index set show up only while a searched stream still uses that set. This holds for logs and counts alike.
- OpenSearch compares message ids by their hashes. In a time bucket (1/500 of the range) of up to about 3000 messages a single message outside the counted index set is noticed. In a larger bucket a few can go unseen, by the usual error of this method about 1 in 4000 of the bucket; in a test with 20000 messages, 2 did and 10 did not. Then the count is short by those few.
- Messages that Graylog processed in the last minute, by grayloki's clock, are not compared, because their copies become visible at different times. Until then a count can miss messages of a stream that has just moved or whose copies became visible before the originals, or count a message twice when its first copy of the range arrives during the query.
- Messages without `gl2_message_id` that are equal in time, line and every field count as one when rows are read.
- Copies use up the window of 10000 rows that Graylog returns for one millisecond, and the 65535 buckets that OpenSearch builds for one aggregate, also copies for streams the user cannot read. So an error of these limits can come earlier because of such a stream. Graylog tells the same user as much: it shows a message of an unreadable stream with an empty title in place of that stream.

Checked on the lab's hard messages (`lab/hard.sh`) with Graylog 7.2.3:

- Graylog trims spaces around a message and removes a leading escape character before grayloki sees it.
- Graylog refuses a message with a field value above 32766 bytes, and stores a nested object as its JSON text.
- A number is grouped as the index holds it. In a `long` field, 499.5 counts under 499.
- Rows of one millisecond have no order of their own, so "Show context" in Explore can repeat or skip lines inside it.
- `unwrap`, `quantile_over_time`, `pattern`, `regexp`, `unpack`, `ip()` and vector matching with `on` answer `400`. `parity/README.md` has the full list.
