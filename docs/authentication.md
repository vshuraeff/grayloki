# Authentication and authorization

Choose a row for the way users sign in to Grafana and a column for Graylog.
**The login must match exactly in both systems**, including case. Grayloki
does not translate aliases, match email addresses or synchronize accounts.
The two systems can use different passwords.

## Compatibility matrix

| Grafana login | Graylog local | Graylog LDAP | Graylog via OAuth2 Proxy | Graylog native OIDC | `GRAYLOKI_ALLOWED_AUTH` |
| --- | --- | --- | --- | --- | --- |
| Local password | Tested | Tested | Tested | Untested | `local` plus UID bindings |
| LDAP | Tested | Tested | Tested | Untested | `ldap` (default) |
| Generic OAuth via Keycloak | Tested | Tested | Tested | Untested | `oauth_generic_oauth` |

Tested means a browser query returned Graylog data in Grafana. The lab used
Grafana 13.3.3, Graylog Open 7.2.3, GLauth 2.5.5 and Keycloak 26.4.7.
The Graylog LDAP column used a separate instance with LDAP enabled.
The [browser lab](../lab/auth/README.md) uses local Graylog accounts by default.

For the two mixed LDAP checks, Alice signed in to Grafana locally and Bob
used the Keycloak redirect. Both signed in to Graylog through LDAP with the
Reader role. Both saw a message from a shared stream. Only Bob saw the
restricted stream. After we transferred its read permission to Alice, only
Alice saw that message on the next query, without either user signing in again.

Graylog's [native OIDC integration](https://go2docs.graylog.org/current/setting_up_graylog/oidc.html)
requires Enterprise. All three entries in that column remain unverified.
For Graylog Open, we recommend [OAuth2 Proxy](#graylog-open-sso-with-oauth2-proxy)
when you want users to sign in to the Graylog web interface through Keycloak.

## Shared setup

1. Follow the [Compose and data source setup](../README.md#add-grayloki-to-an-existing-docker-compose-stack).
   Grafana sends the shared workload header and a signed user identity.
   Set `GRAYLOKI_GRAFANA_URL` to the reachable Grafana base URL,
   `GRAYLOKI_GRAFANA_ISSUER` to Grafana's public `root_url` and
   `GRAYLOKI_GRAFANA_AUDIENCE` to the organization, for example `org:1`.
2. Ensure the user's Graylog account exists and has the required stream
   permissions. If the provider provisions accounts on first login, sign in
   to Graylog first. Check the actual username in each application.
3. Enable [trusted header authentication](https://go2docs.graylog.org/current/setting_up_graylog/trusted_header_authentication.htm)
   in Graylog. Match the header to `GRAYLOKI_TRUSTED_HEADER` (default
   `Remote-User`). Trust only Grayloki's source address and, if present,
   the web SSO proxy's address in `trusted_proxies`.
   Keep this connection private and use TLS across network boundaries.
4. Add one of the following configurations to the Grayloki service, then
   recreate it with `docker compose up -d --force-recreate grayloki`.

Grayloki verifies Grafana's signature, issuer, audience, time limits and
user type before applying the method policy. It uses the verified username
to obtain a per-user Graylog session. Graylog decides which streams the
user can read. Grayloki does not need user passwords or an OAuth access token.
The deny list (`GRAYLOKI_DENY_USERS`, default `admin`) applies to every method
and ignores case. Background queries without a signed user are rejected.

## Local accounts

Create users separately in Grafana and Graylog. Choose independent passwords.
For each allowed user, look up the **Grafana user UID** as a server administrator.
In Grafana 13.3, open **Administration → Users and access → Users → All users**,
select the account and copy the last segment of `/admin/users/edit/<uid>`.
Alternatively, use the [user lookup API](https://grafana.com/docs/grafana/latest/developer-resources/api-reference/http-api/api-legacy/user/#get-single-user-by-username-login-or-email)
and read `uid` and `login` from the same record.

```yaml
environment:
  GRAYLOKI_ALLOWED_AUTH: local
  GRAYLOKI_LOCAL_USERS: "cg6ugpbusalmoe=alice,bd7f2ixq5h18ga=bob"
```

Replace the example UIDs with your own. Use one unique UID per login.
Commas and equals signs delimit entries. Do not put spaces around `=`.
Grayloki rejects missing bindings at startup when `local` is enabled.
It also rejects duplicate UIDs or logins, and bindings supplied without `local`.

Grafana [signs the UID as `identifier`](https://github.com/grafana/grafana/blob/v13.3.3/pkg/services/auth/idimpl/service.go#L91-L112).
The numeric user ID, `sub`, email and data source UID cannot replace it.
A local browser session can omit `authenticatedBy`. Grayloki treats that
case, an empty value, `password` and `local` as local only when the signed UID
and login match the same configured pair. A renamed or recreated account
loses access until an administrator verifies the identity and updates the pair.
Remove obsolete pairs before reassigning usernames.

**Migration:** If your allowlist contains `password`, replace it with `local`
and add the bindings before upgrading. Grayloki rejects `password` as a
configuration value to prevent unrestricted access by mutable login.

## LDAP

```yaml
environment:
  GRAYLOKI_ALLOWED_AUTH: ldap
```

Configure [Grafana LDAP](https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/ldap/)
to use the directory's login attribute. If Graylog also uses LDAP, map its
username to the same attribute, for example `uid` in FreeIPA. Users sign in
through each application's own form. A shared directory does not give the
two applications a shared browser session.

Provision directory users through their first LDAP login. Avoid linking
existing local Grafana accounts that retain a usable local password.
Grafana can [report the stored provider on later requests](https://github.com/grafana/grafana/blob/v13.3.3/pkg/services/authn/clients/session.go#L58-L85).

## Generic OAuth and OIDC

```yaml
environment:
  GRAYLOKI_ALLOWED_AUTH: oauth_generic_oauth
```

Register Grafana with the identity provider using
`<grafana-root-url>/login/generic_oauth` as the callback. Configure
[Generic OAuth](https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/generic-oauth/)
in Grafana with the provider's client ID, endpoints and scopes. For Keycloak,
the lab uses `openid profile email` and `login_attribute_path = preferred_username`.
Make sure the provider controls this attribute and users cannot rename themselves.
Keep the Grayloki issuer set to Grafana's root URL even when Grafana uses OIDC.

If Graylog uses native OIDC, configure its client separately and verify that its
resulting username matches Grafana's login. The trusted header setup still
applies. Other Grafana OAuth connectors can report a different method name.
Allow only the exact method you have verified.

## Graylog Open SSO with OAuth2 Proxy

**Recommended for Keycloak SSO on Graylog Open.** Use two OIDC clients in
one realm. Grafana handles its own login. [OAuth2 Proxy](https://github.com/oauth2-proxy/oauth2-proxy)
handles the Graylog browser login. Grayloki continues to query Graylog directly.
If users only need SSO in Grafana, skip the proxy.

```text
Browser → OAuth2 Proxy → Graylog web interface
Browser → Grafana → Grayloki → Graylog REST API
```

### 1. Align identities

Create the Graylog accounts and grant stream access before testing. The proxy
does not provision users or synchronize groups. Require a stable, unique,
administrator-controlled `preferred_username` in Keycloak. Its value must match
the Graylog username and Grafana login exactly.

Register a confidential client named `graylog-web` in Keycloak. Enable the
authorization code flow with PKCE S256 and register the exact redirect URI
`https://logs.example.com/oauth2/callback`. The other client belongs to
[Grafana](#generic-oauth-and-oidc) and has its own callback. Restrict client
access in Keycloak to the intended users.

### 2. Configure both trusted callers

Set Graylog's external URI to the public proxy URL, for example
`https://logs.example.com/`. Under **System → Authentication → Authenticators**, enable
trusted header authentication and set the username header to
**`X-Forwarded-Preferred-Username`**. OAuth2 Proxy supplies it from
`preferred_username`. Do not assume `X-Forwarded-User` contains the login.

Give OAuth2 Proxy and Grayloki stable, distinct source addresses. For example,
if Graylog sees them as `192.0.2.10` and `192.0.2.11`, use the following
settings on the Graylog container. Replace both example addresses.

```yaml
environment:
  GRAYLOG_HTTP_EXTERNAL_URI: https://logs.example.com/
  GRAYLOG_TRUSTED_PROXIES: "192.0.2.10/32,192.0.2.11/32"
```

Keep the Graylog backend private. Trust individual addresses only. Make sure
no other workload shares a trusted source address through network translation.
Strip incoming identity headers at the public edge and keep OAuth2 Proxy's
default header stripping enabled.

Set the same header on Grayloki. Retain the other [required settings](../README.md#configuration).
The example uses Generic OAuth in Grafana. For local or LDAP login, use the
corresponding row in the matrix.

```yaml
environment:
  GRAYLOKI_TRUSTED_HEADER: X-Forwarded-Preferred-Username
  GRAYLOKI_GRAYLOG_URL: http://graylog:9000
  GRAYLOKI_ALLOWED_AUTH: oauth_generic_oauth
```

### 3. Run the proxy

This Compose fragment assumes an HTTPS ingress forwarding the entire
`logs.example.com` host to `oauth2-proxy:4180` on a private network.
Replace the example hostnames, realm and email domain. The issuer must be
reachable by both browsers and the proxy. Use TLS for upstream traffic
across network boundaries.

```yaml
services:
  oauth2-proxy:
    image: quay.io/oauth2-proxy/oauth2-proxy:v7.15.6
    environment:
      OAUTH2_PROXY_CLIENT_SECRET: ${GRAYLOG_WEB_CLIENT_SECRET:?provide the Keycloak client secret}
      OAUTH2_PROXY_COOKIE_SECRET: ${GRAYLOG_WEB_COOKIE_SECRET:?provide a separate random cookie key}
    command:
      - --http-address=0.0.0.0:4180
      - --provider=oidc
      - --client-id=graylog-web
      - --oidc-issuer-url=https://sso.example.com/realms/company
      - --redirect-url=https://logs.example.com/oauth2/callback
      - --scope=openid profile email
      - --code-challenge-method=S256
      - --email-domain=example.com
      - --cookie-secure=true
      - --pass-basic-auth=false
      - --pass-user-headers=true
      - --skip-provider-button=true
      - --request-logging=false
      - --upstream=http://graylog:9000/
```

Supply the client secret and an independent random 32-byte cookie key in
[OAuth2 Proxy's supported format](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview/)
through your deployment's secret manager. Keep both separate from the
Grafana–Grayloki workload secret.

### 4. Verify the result

1. In a fresh browser profile, open the public Graylog URL. Sign in at
   Keycloak. Confirm the Graylog user menu shows the expected login without
   a Graylog password prompt.
2. Open Grafana in the same profile and select **Sign in with Keycloak**.
   With an active Keycloak session, the redirect should complete without
   another password prompt. Local and LDAP Grafana users still use their
   own login form.
3. Compare Graylog Search and a Grafana query for two users who can both
   read a shared stream but have different access to a restricted stream.
   Verify actual messages in both interfaces.

We tested OAuth2 Proxy 7.15.6 with Keycloak 26.4.7 and two existing Graylog
Open 7.2.3 accounts. Both interfaces showed the same messages. Transferring
the restricted stream permission changed both views on the next query.
The lab used loopback HTTP with separate browser and container OIDC endpoints.
The HTTPS ingress and automatic discovery example above is a deployment
template. Single logout was not tested.

## Mixed deployments and checks

For a phased migration, use `GRAYLOKI_ALLOWED_AUTH=local,ldap,oauth_generic_oauth`
and supply `GRAYLOKI_LOCAL_USERS` for local accounts. External providers are
trusted for their usernames independently of the local bindings. Use distinct
login spaces or ensure that the same login always identifies the same person.

In Explore, select Grayloki and query `{service_name=~".+"}` over a known time
range. Compare results for two users with different stream access. If requests
fail, check `docker compose logs grayloki` for the rejection reason.

| Symptom | Check |
| --- | --- |
| Startup error naming local users | Check the allowlist and the syntax and uniqueness of the UID pairs. |
| `authentication method not allowed` | Check the provider, the exact login and the UID of the Grafana account. |
| `user missing or denied` | Check the Grafana login and `GRAYLOKI_DENY_USERS`. |
| A request logged under the expected login returns 401 | Check the Graylog account, trusted header and actual source address. |
| A query succeeds but returns no rows | Check stream access, time range and the field mapped to `service_name`. |

For repeatable browser checks, see the [authentication lab](../lab/auth/README.md).
