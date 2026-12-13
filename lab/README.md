# grayloki lab

One instance of each component, ports on 127.0.0.1 only:

| Component | Image | Port |
| --- | --- | --- |
| Graylog (open) | graylog/graylog:7.2.3 | 19000 (admin/admin), GELF HTTP 12201 |
| MongoDB | mongo:8.0 | internal |
| OpenSearch | opensearchproject/opensearch:2.19.8 | internal |
| Grafana | grafana/grafana:13.3.3 | 13030 (admin/admin) |
| Loki | grafana/loki:latest (3.7.11 at the time of writing) | 13100 |
| sniffer | ./sniffer (Go logging reverse proxy, stub mode when UPSTREAM is empty) | 13101 |
| ldap | glauth/glauth:v2.5.5 (directory for Grafana logins, 172.31.77.40:3893) | internal |

Grafana's provisioned datasource "Loki via sniffer" points at the sniffer, which forwards to the real Loki and appends every request (path, query, headers, body, first 2 KiB of the answer) to `captures/requests.jsonl`. The values of `Authorization`, `Cookie`, `X-Grafana-Id` and the workload header are redacted.

```sh
# once per checkout: a random Graylog password secret (at least 16 characters)
echo "GRAYLOG_PASSWORD_SECRET=$(openssl rand -hex 32)" > .env
# and the workload secret that Grafana sends to grayloki and grayloki checks
mkdir -p secrets && (umask 022; openssl rand -hex 24 | tr -d '\n' > secrets/workload)
docker compose up -d --build
./seed.sh                                # once Graylog answers /api/system/lbstatus
./hard.sh                                # messages that are hard to serve, after seed.sh
docker compose --profile demo up -d      # the simulated shop
```

`secrets/workload` is gitignored and mounted read-only at `/run/secrets/grayloki_workload` in the grayloki service and in Grafana; the provisioned datasource `grayloki` (uid `grayloki`, `http://grayloki:3100`) sends it as `X-Grayloki-Workload` through `$__file{}`. The file is world-readable because grayloki runs as uid 65534 and Grafana as 472. Grafana reads it at start, so restart Grafana after replacing it. The older `Loki via sniffer` datasource keeps its own fixed value.

`seed.sh` takes no arguments and can be run again. It looks up the Graylog inputs, streams (`app`, `audit` and `app-errors` with rule `level_name=error`) and users before creating them. Every synthetic message carries a stable id in the GELF field `_seed_id` in Graylog and the structured metadata `seed_id` in Loki. The expected ids are `seed-0001` to `seed-0300` and `dualstream-0001` (`DUALSTREAM probe error`, in `app` and `app-errors`). Timestamps are the anchor stored in `.seed-anchor` (gitignored, written on the first run) plus 12 s per id, so a rerun produces the same (timestamp, id) pairs. The script sends only missing fixtures and checks for every expected id in each store. If a store still lacks fixtures after 90 checks, the script exits nonzero and reports how many are missing.

Users, with the password `<login>-Passw0rd!` in Graylog and Grafana alike:

| Login | Graylog streams | Grafana role |
| --- | --- | --- |
| `alice` | app, shop, infra | Admin, to edit datasources and dashboards |
| `bob` | the same, audit, app-errors, security and the streams of `hard/messages.jsonl` | Editor |
| `carol` | the streams that `hard.sh` fills itself; Graylog time zone Asia/Kolkata | Editor |

An Admin of Grafana gets no more logs than anyone else: grayloki asks Graylog as the login.

## Logs to try things on

`loggen` writes the same lines to Graylog and to Loki, so the datasources `grayloki` and `Loki via sniffer` answer the same query with the same lines. It fills in the last 12 hours at its first start (`LOGGEN_BACKFILL`) and then goes on at `LOGGEN_RATE` requests a second. The lines are JSON, logfmt, an access log, PostgreSQL messages and Java stack traces, and one line a minute from `oddities` is awkward to render. The stream `security` is closed to alice.

Every hour repeats the same incidents:

| Minute | What happens | Where it shows |
| --- | --- | --- |
| 5 | deploy of a new version | `orders` |
| 10-13 | the payment provider times out | `payments`, `orders`, status 502 in `gateway` and `edge` |
| 25-26 | database lock waits and deadlocks | `postgres`, slow requests, status 500 |
| 40-43 | password guessing from 198.51.100.66, then a successful login | `auth`, bob only |
| 50 | ten times the traffic | everywhere |

Queries to start from:

```logql
{service_name="orders"} |= "payment failed" | json
{service_name="gateway"} | status>=500
{service_name="payments"} |~ "(?i)timeout" != "retrying"
{service_name=~".+"} | client_ip="198.51.100.66"
{graylog_stream="security"} |= "role_granted"
sum by (service_name) (count_over_time({level=~"error|critical"} [5m]))
topk(5, sum by (user_id) (count_over_time({service_name="auth"} |= "bad_password" [1h])))
sum(rate({facility="shop", level="error"} [5m])) / sum(rate({facility="shop"} [5m]))
```

Both datasources have correlations (`grafana/provisioning/datasources/ds.yaml`). The details of a line in Explore link to all lines of its request, its order or its client address, and to the same request in the other datasource. The dashboard `Shop logs` has a switch between the two datasources.

`hard.sh` adds messages that Graylog accepts and a Loki client may stumble over. `hard/messages.jsonl` has 169 of them for bob, dated 2026-12-09 09:00 to 10:00 UTC: odd service names and levels, control characters, broken JSON, clashing and reserved field names, 40 messages in one millisecond, streams that share a title. The script makes another 21 for carol, 14:00 to 15:00 UTC: messages stored in two index sets, also for a stream that carol cannot read, 1800 field names, a text level, lists as values. The fixed dates keep them out of the recent range. `go test -run TestHard` in `e2e` checks them.

## Logins

For a separate Grafana with local users, Keycloak redirects or LDAP, see
the [authentication lab](auth/README.md). Stop it before running the Go
test container because they share the same trusted address.

Grafana logins go through the `ldap` service, as in production, so their Grafana sessions carry `authenticatedBy: ldap` and grayloki runs with `GRAYLOKI_ALLOWED_AUTH=ldap`; a session of a local Grafana account without a directory association carries no method and grayloki answers 401. The directory is glauth with its config inline in `compose.yaml` (`configs.glauth`): the users with the same password as in Graylog, emails `<login>@example.test`, primary group `grafana-editors`, which `grafana/ldap.toml` maps to Editor because Explore and Logs Drilldown need `datasources:explore`. alice is also in `grafana-admins`, which maps to Admin. Grafana binds as the user logging in (`cn=<login>,ou=grafana-editors,ou=users,dc=grayloki,dc=lab`) and searches `ou=users` with that bind, so there is no service account or bind password; the password hashes are lab-only fixtures. Compose does not recreate the `ldap` service when only `configs.glauth` changes, so apply such a change with `up -d --no-deps --force-recreate ldap`; restart Grafana after changing `grafana/ldap.toml`.

Grafana keeps its data in the volume `grafana-dir`, in which `alice` and `bob` are directory-only accounts: neither existed before its first login, which created it from the directory without a local Grafana password. The e2e suite and the browser check of Logs Drilldown were verified with these accounts on a fresh `grafana-dir` volume. In the Grafana 13.3.3 source (read, not exercised) the local password check of such an account compares against an empty stored hash and cannot succeed, and while LDAP is enabled the password change, reset and admin password APIs refuse to set one for it. The older volume `grafana` is still defined but no longer mounted: its `alice` and `bob` are local accounts made by earlier seeds and linked to LDAP on a later login. Per the same source, not exercised in the lab: a linked account keeps its local login state, Grafana tries that password when the LDAP login fails, and every browser session of the account takes its method from the stored LDAP association, so such sessions may carry `ldap` whichever password opened them. Do not mount that volume for grayloki checks. `admin` stays a local Grafana user. Graylog users stay local: grayloki passes the login to Graylog in the trusted header.

`GRAYLOG_TRUSTED_PROXIES` is `172.31.77.30/32, 172.31.77.31/32`: `.30` is reserved for the grayloki service and `.31` for the Go test runner, `docker run --rm --network grayloki-lab_lab --ip 172.31.77.31 -v <repo>:/src -w /src golang:1.27-alpine go test -tags <integration|e2e> ./...`; call Graylog by its IPv4 `172.31.77.10`, because the name `graylog` resolves to IPv6 and the request is then refused. Grafana's datasource sends the workload header `X-Grayloki-Workload`.

The sniffer's stub mode (empty `UPSTREAM`) has not been exercised; its health-check answer is not valid.
Lab-only settings: the OpenSearch disk threshold is disabled and the Loki WAL is off because the Docker VM disk on the development host was above 90%.

The lab sets `GRAYLOKI_SERVICE_FIELD=service`, `GRAYLOKI_LABEL_FIELDS=facility,env` and `GRAYLOKI_SCAN_LIMIT=50000`. A metric over a field of the line, such as `| json | total > 100`, reads the matching lines from Graylog and answers `400` above the scan limit; narrow the selector or the range then.

An empty-field check on Graylog 7.2.3 used one GELF message outside the seed window with `_service:"grayloki-u9-review"`, `_u9_empty:""`, and `_u9_present:"present"`. The messages API returned `"-"` with type `unknown` for `u9_empty` and `"present"` with type `string` for `u9_present`. Neither `_exists_:u9_empty` nor `u9_empty:""` matched. The aggregate grouped the empty field under `(Empty Value)` with a field count of zero. Graylog dropped the empty optional value from this message.

## End-to-end tests

Package `e2e` (build tag `e2e`, `../e2e`) runs against the stand from the test runner container, the only address besides grayloki that Graylog trusts for per-user sessions:

```sh
cd .. && docker run --rm --network grayloki-lab_lab --ip 172.31.77.31 -v "$PWD":/src -v grayloki-gomod:/go/pkg/mod -v grayloki-gocache:/root/.cache/go-build -w /src golang:1.27-alpine go test -tags e2e -count=1 -v ./e2e
```

The integration tests run the same way with `-tags integration`, `-e GRAYLOKI_SEED_ANCHOR_FILE=/src/lab/.seed-anchor` and `./internal/...`. They and `TestHard` need the messages of `hard.sh`.

Only one runner can hold `172.31.77.31`, so retry when the address is taken. `-run TestOracle` selects the tests that compare Graylog sessions against real Loki and Grafana helpers against the sniffer datasource. `-run TestFacade` selects tests against the `grayloki` datasource, which requires the facade to serve the Loki API. The tests use the window from `lab/.seed-anchor` with a one-minute margin on both sides. Fixture checks report any of the 301 expected ids missing in Graylog (as admin) or Loki. Run `./seed.sh` from `lab/` to fill in missing fixtures. Addresses come from `E2E_GRAYLOG_URL`, `E2E_GRAFANA_URL` and `E2E_LOKI_URL` (defaults: `http://172.31.77.10:9000`, `http://grafana:3000`, `http://loki:3100`) and the anchor path from `E2E_SEED_ANCHOR` (default `../lab/.seed-anchor`).
