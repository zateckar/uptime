# HTTP monitor

Watches HTTP and HTTPS addresses, explains failures, and tells Slack or Telegram once per incident. One container, one SQLite file, one third-party package (all vendored).

- Phase timings (DNS, TCP, TLS, TTFB, download, redirects) and trends for 24 hours, 7, 30 and 90 days
- Incidents after a set number of failures in a row, with alerts that are retried and survive restarts
- Certificate, DNS and domain registration details, and one warning per expiring certificate and channel
- Workspaces with viewers, editors and owners, invitation links, and OpenID Connect sign-in

## Start

1. Create a key. It encrypts header values, channel tokens and password hashes. Keep a copy outside this server.

   ```
   openssl rand -base64 32 > monitor_key
   ```

   The container's user (65532) must be able to read this file.

2. Set `MONITOR_URL` in [compose.yaml](compose.yaml) to the address people will open, then start:

   ```
   docker compose up -d --build
   ```

3. Read the setup link from the log and open it to create the first account:

   ```
   docker compose logs monitor
   ```

   Each start prints a new link until the first account exists.

To try it on your own machine without HTTPS, set `MONITOR_URL` to `http://localhost:8080`.

> If you lose the key, the app does not start, and stored header values, channel tokens and passwords cannot be recovered.

## Settings

| Variable | Meaning | Default |
|---|---|---|
| `MONITOR_URL` | Address people open, with `https://`. Plain `http://` works only for localhost | required |
| `MONITOR_KEY` or `MONITOR_KEY_FILE` | 32-byte key in base64, or a file with it | required |
| `MONITOR_LISTEN` | Address to listen on | `:8080` |
| `MONITOR_DB` | Database file. Use a local disk, not a network share | `/data/monitor.db` |
| `MONITOR_ALLOW_CIDRS` | Internal ranges that may be monitored, such as `10.0.0.0/8,192.168.1.0/24` | none |
| `HTTPS_PROXY`, `NO_PROXY` | Proxy for alerts, sign-in and registration lookups. Checks always connect directly | none |

Private, loopback and link-local addresses are blocked unless you allow them, because anyone who can add a monitor could otherwise reach your internal network. Cloud metadata addresses stay blocked in any case.

To trust a private certificate authority, mount its certificates and set `SSL_CERT_DIR=/etc/ssl/certs:/your/folder`.

### Single sign-on (OpenID Connect)

Register this redirect address with your provider: `https://monitor.example.com/oidc/callback`.

| Variable | Meaning |
|---|---|
| `MONITOR_OIDC_ISSUER` | Issuer address, exactly as the provider writes it. Turns single sign-on on |
| `MONITOR_OIDC_CLIENT_ID` | Client ID |
| `MONITOR_OIDC_CLIENT_SECRET` or `..._SECRET_FILE` | Client secret. Leave it out for a public client |
| `MONITOR_OIDC_NAME` | Text on the button. Default: `Single sign-on` |
| `MONITOR_OIDC_ALLOW_SUBJECTS`, `_ALLOW_EMAILS`, `_ALLOW_DOMAINS`, `_ALLOW_GROUPS` | Who may sign in, separated by commas. A match in any list is enough. Without lists, everyone at the provider may |

Emails and domains count only when the provider marks the address as verified. Groups come from the `groups` claim. Lists are checked at each sign-in; a session that has already started lasts up to 7 days. Signing in alone gives no access to a workspace: people also need an invitation.

## Reverse proxy

The app speaks plain HTTP and expects a proxy to add HTTPS. Pass the original `Host` header on. No other headers are needed. A minimal Caddy example:

```
monitor.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

## Back up and restore

Make a copy while the app runs:

```
docker compose exec -T monitor /monitor backup - > backup.db
```

The volume needs free space for a second copy while this runs. To restore, use the key the backup was made with:

```
docker compose stop
docker compose run --rm -T monitor restore - < backup.db
docker compose up -d
```

The current database is replaced only if the backup is complete and the key fits. Everyone signs in again afterwards.

## Forgotten password

This prints a new password and ends the user's sessions:

```
docker compose exec monitor /monitor reset-password USER
```

## Replace the key

```
openssl rand -base64 32 > monitor_key_new
docker compose stop
docker compose run --rm -v "$PWD/monitor_key_new:/new:ro" -e MONITOR_NEW_KEY_FILE=/new monitor rotate-key
mv monitor_key_new monitor_key
docker compose up -d
```

Old backups still need the old key.

## What is stored, and for how long

Recent checks: 25 hours, 16 bytes each. Trends: 7, 30 and 90 days. Failures too short to become an incident: 90 days. Incidents and alerts: always. For 100 monitors checked every minute, the measurements take about 4 MB.

Alerts are delivered at least once: if the app is killed just after Slack or Telegram accepted a message, that message may be sent twice.

Not every registry publishes registration details (RDAP). Domains under `.de`, `.io` and `.eu`, for example, show "Registry does not publish RDAP".

## Develop

Needs Go 1.27 and a C compiler.

```
go vet ./... && go test -race ./...
MONITOR_URL=http://localhost:8080 MONITOR_DB=./monitor.db MONITOR_KEY=$(openssl rand -base64 32) go run ./cmd/monitor
```

This makes a new key each time, so delete `monitor.db*` before the next start, or keep the key.

The design is described in [docs/architecture.md](docs/architecture.md).
