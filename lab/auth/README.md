# Browser checks for Grayloki authentication

Start the [main lab](../README.md), run its seed step and start the demo
log generator. This separate Compose project uses the existing Graylog
accounts and streams, the same workload file and the Go test runner's
trusted address. Stop the test runner before starting this project.
The original Grafana and Grayloki containers stay running.

Run these commands from `lab/auth`. Ports 23030 and 28080 must be available
on loopback. Use only disposable credentials. The temporary Grafana database
is in memory and resets when the container stops.

## Local and Generic OAuth

1. Start Grafana and the public Keycloak client with PKCE.

   ```sh
   docker compose up -d auth-grafana keycloak
   ```

2. Open [Grafana](http://127.0.0.1:23030/) as the lab administrator
   (`admin` / `admin`). In **Administration → Users and access → Users**
   create a local user with login `alice`, email `alice@example.test` and
   an independent lab password. Give the account the Editor role. Open its
   details and copy the UID from the end of `/admin/users/edit/<uid>`.
3. Bind that UID to Alice. Replace the example UID before running the command.

   ```sh
   export GRAYLOKI_LOCAL_USERS='replace-with-uid=alice'
   docker compose up -d --build auth-grayloki
   ```

4. In separate browser profiles, sign in to Grafana as local `alice` and use
   **Sign in with Keycloak** as `bob` with the disposable password
   `lab-bob-only`. Use the exact loopback hostname in the link. Keycloak
   must redirect back to Grafana.
5. Open [Shop logs](http://127.0.0.1:23030/d/shop-logs/shop-logs?from=now-10m&to=now)
   in each profile. After the generator has produced traffic, both should see
   `gateway`. Only Bob should see `auth` in **Lines by service**. Check that
   `docker compose logs auth-grayloki` reports successful requests for both logins.
6. Check the binding by temporarily configuring a different UID.

   ```sh
   GRAYLOKI_LOCAL_USERS='unassigned-uid=alice' docker compose up -d auth-grayloki
   ```

   Reload both dashboards. Alice should get a method rejection in the logs
   while Bob still receives data. Restore the exported binding and reload.

   ```sh
   docker compose up -d auth-grayloki
   ```

## LDAP

Start this check with a fresh Grafana database. The override uses the main
lab's LDAP server and only accepts LDAP users. Graylog accounts remain local.

```sh
docker compose down
docker compose -f compose.yaml -f ldap.yaml up -d --build auth-grafana auth-grayloki
```

Open a fresh browser profile and sign in to the same Grafana URL through its
native form with the [directory fixture](../README.md#logins) for Alice.
Check **Shop logs** as above. The Grafana user list should show LDAP.

## Cleanup

```sh
docker compose down
unset GRAYLOKI_LOCAL_USERS
```

This releases the test runner address and keeps the main lab running.
