# Grayloki

Use Grafana Explore and Logs Drilldown to query logs stored in Graylog. Grayloki
runs alongside Grafana and serves the Loki **read** API. It translates LogQL
queries into Graylog searches under the signed-in user's login, so Graylog
stream permissions determine which logs appear.

```text
Grafana (Loki data source) → http://grayloki:3100/ → Graylog REST API
```

You can keep your existing ingestion pipeline. Grayloki stores no log data and
does not accept Loki pushes. See [supported queries and limits](docs/design.md)
for differences from Loki.

See [authentication and compatibility](docs/authentication.md) for local
accounts with independent passwords, LDAP, and Generic OAuth with OIDC.
For browser SSO with Graylog Open, we recommend
[Keycloak and OAuth2 Proxy](docs/authentication.md#graylog-open-sso-with-oauth2-proxy).
The proxy is optional and only handles access to the Graylog web interface.

## Add Grayloki to an existing Docker Compose stack

The example assumes Grafana and Graylog are reachable as `grafana:3000` and
`graylog:9000` on the same private Compose network. The [lab](lab/README.md)
includes a complete example with Grafana 13.3.3, Graylog 7.2.3 and LDAP.

Before starting, check these prerequisites.

- Grafana sends a signed `X-Grafana-Id` for the logged-in user. The login
  must exactly match the Graylog username. The example uses LDAP. For
  [local accounts](docs/authentication.md#local-accounts) or
  [Generic OAuth](docs/authentication.md#generic-oauth-and-oidc), change the
  authentication settings in the Grayloki service.
- Enable trusted header authentication in Graylog. This example uses
  `Remote-User` and trusts only Grayloki's stable source address. If using
  OAuth2 Proxy, follow the [shared header and proxy settings](docs/authentication.md#graylog-open-sso-with-oauth2-proxy)
  instead. Do not trust the whole Docker subnet.
- Prepare one random workload secret outside the repository, for example
  with `openssl rand -hex -out grayloki_workload 32` in your deployment
  directory. Both containers must be able to read the same file (Grafana UID
  472, Grayloki UID 65534). Keep it out of version control.

### 1. Update Compose

Merge these settings into your existing services. Keep your Grafana login
configuration, volumes and network settings. Replace the example issuer with
Grafana's public `root_url`, including its trailing slash and any subpath.
Use your existing network's static address assignment for Grayloki.

```yaml
services:
  grafana:
    image: grafana/grafana:13.3.3
    secrets: [grayloki_workload]
    volumes:
      - ./grayloki.yaml:/etc/grafana/provisioning/datasources/grayloki.yaml:ro

  grayloki:
    image: vshuraeff/grayloki:latest
    environment:
      GRAYLOKI_LISTEN: ":3100"
      GRAYLOKI_GRAYLOG_URL: http://graylog:9000
      GRAYLOKI_GRAFANA_URL: http://grafana:3000
      GRAYLOKI_GRAFANA_ISSUER: https://grafana.example.com/
      GRAYLOKI_WORKLOAD_SECRET_FILE: /run/secrets/grayloki_workload
    secrets: [grayloki_workload]

secrets:
  grayloki_workload:
    file: ./grayloki_workload
```

Grafana connects over the Compose network. No host port is required. To
change the port, set `GRAYLOKI_LISTEN` to, for example, `:3200` and change
the data source URL to `http://grayloki:3200/`.

### 2. Provision the Loki data source

Save this as `grayloki.yaml` beside your Compose file. Grafana reads the
workload secret at startup and sends it with each request.

```yaml
apiVersion: 1
datasources:
  - name: Grayloki
    uid: grayloki
    type: loki
    access: proxy
    url: http://grayloki:3100/
    jsonData:
      httpHeaderName1: X-Grayloki-Workload
    secureJsonData:
      httpHeaderValue1: $__file{/run/secrets/grayloki_workload}
```

### 3. Check a query

Run `docker compose up -d grayloki grafana`. Sign in as a directory user
with access to a Graylog stream, open **Explore**, select **Grayloki** and
choose a time range with known messages. Start with this query.

```logql
{service_name=~".+"}
```

By default, `service_name` comes from Graylog's `source` field. Set
`GRAYLOKI_SERVICE_FIELD` if your services use a different field.

A direct HTTP request without Grafana's signed user identity and the workload
header returns `401`. For a `401` in Explore, check the shared file, issuer,
organization, login method and denied usernames. Background requests without
a user, including alert evaluation, are rejected. After rotating the shared
file, recreate both containers so they read the new value.

## Configuration

Grayloki reads environment variables at startup. Blank values use the default.
Lists are comma-separated. Durations accept Go units such as `250ms` and `1s`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `GRAYLOKI_LISTEN` | `:3100` | HTTP bind address in `host:port` form. An empty host listens on all interfaces. |
| `GRAYLOKI_GRAYLOG_URL` | Required | Graylog base URL, without credentials or the `/api` suffix. |
| `GRAYLOKI_GRAFANA_URL` | Required | Internal Grafana base URL used to fetch signing keys from `/api/signing-keys/keys`. |
| `GRAYLOKI_GRAFANA_ISSUER` | Grafana URL with a trailing slash | Exact issuer in Grafana's signed token. Override when the public URL differs from the internal URL. |
| `GRAYLOKI_GRAFANA_AUDIENCE` | `org:1` | Expected token audience for the Grafana organization. |
| `GRAYLOKI_WORKLOAD_SECRET_FILE` | Required | Path inside the container to the shared, nonempty secret file. Trailing line endings are removed. |
| `GRAYLOKI_WORKLOAD_HEADER` | `X-Grayloki-Workload` | Must match the custom header configured on the Loki data source. |
| `GRAYLOKI_ALLOWED_AUTH` | `ldap` | Allowed Grafana methods, e.g. `local`, `ldap`, `oauth_generic_oauth` or a comma-separated list. |
| `GRAYLOKI_LOCAL_USERS` | Unset | Required only with `local`. Comma-separated Grafana UID and login pairs such as `uid1=alice,uid2=bob`. |
| `GRAYLOKI_DENY_USERS` | `admin` | Grafana logins blocked from querying Graylog. |
| `GRAYLOKI_TRUSTED_HEADER` | `Remote-User` | Header configured for Graylog trusted authentication. |
| `GRAYLOKI_SERVICE_FIELD` | `source` | Graylog field mapped to the Loki `service_name` label. |
| `GRAYLOKI_LABEL_FIELDS` | Empty | Additional Graylog fields to expose as labels, e.g. `facility,env`. |
| `GRAYLOKI_SCAN_LIMIT` | `10000` | Positive limit on rows scanned per query. |
| `GRAYLOKI_MAX_BUCKETS` | `50000` | Positive limit on groups per aggregate result and windows per query. |
| `GRAYLOKI_LINE_SEARCH` | `true` | Narrow line filters using indexed message words. Set to `false` if the index analyzer rewrites words. |
| `GRAYLOKI_TAIL_POLL` | `1s` | Positive polling interval for live tail. |
| `GRAYLOKI_TAIL_LATENESS` | `30s` | Look back from the newest row to include late arrivals. Use `0s` to disable the lookback. |

## Images and releases

The [GitHub Actions workflow](.github/workflows/docker.yml) tests the Go
module and publishes the same `linux/amd64` and `linux/arm64` images to
[Docker Hub](https://hub.docker.com/r/vshuraeff/grayloki) (`vshuraeff/grayloki`)
and [GitHub Container Registry](https://github.com/vshuraeff/grayloki/pkgs/container/grayloki)
(`ghcr.io/vshuraeff/grayloki`).
A push to `master` alone does not publish an image.

| Git tag | Image tags in both registries |
| --- | --- |
| `v1.0.0` | `1.0.0`, `latest` |
| `v1.0.1-rc.1` | `1.0.1-rc.1` |

Use SemVer tags prefixed with `v` and omit build metadata. Each stable
release updates `latest`. Pin a version for reproducible deployments.
To republish a stable release, run **Publish Docker image** from `master`
and enter the existing Git tag. This also updates `latest` in both registries.

The workflow uses `GITHUB_TOKEN` with `packages: write` for GHCR. For Docker Hub,
it uses the GitHub repository owner's username and the Actions secret
`DOCKERHUB_CI_TOKEN` with repository read and write permissions.

## Local development

```sh
go test ./...
go build ./cmd/grayloki
docker build -t grayloki:dev .
```

See the [lab guide](lab/README.md) for end-to-end tests and the
[design notes](docs/research/2026-12-10-options.md) for the approach.
