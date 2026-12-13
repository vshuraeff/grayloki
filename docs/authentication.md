# Authentication and authorization

Choose a row for the way users sign in to Grafana and a column for Graylog.
**The login must match exactly in both systems**, including case. Grayloki
does not translate aliases, match email addresses or synchronize accounts.
The two systems can use different passwords.

## Compatibility matrix

| Grafana login | Graylog local | Graylog LDAP | Graylog native OIDC | `GRAYLOKI_ALLOWED_AUTH` |
| --- | --- | --- | --- | --- |
| Local password | Tested | Tested | Untested | `local` plus UID bindings |
| LDAP | Tested | Tested | Untested | `ldap` (default) |
| Generic OAuth via Keycloak | Tested | Tested | Untested | `oauth_generic_oauth` |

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
The Keycloak checks exercised the Grafana side of OIDC.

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
   `Remote-User`). Restrict `trusted_proxies` to Grayloki's source address.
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

If Graylog uses OIDC, configure its client separately and verify that its
resulting username matches Grafana's login. The trusted header setup still
applies. Other Grafana OAuth connectors can report a different method name.
Allow only the exact method you have verified.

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
