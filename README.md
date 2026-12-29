# HTTP monitor

Watches HTTP and HTTPS addresses, explains failures, and tells Slack or Telegram once per incident. One container, one SQLite file, one third-party package (all vendored).

![A monitor that is down: response time graph with outages in red, certificate, domain and DNS validity, and the incident with its alerts](docs/screenshot.png)

- Phase timings (DNS, TCP, TLS, TTFB, download, redirects) and trends for 24 hours, 7, 30 and 90 days
- Incidents after a set number of failures in a row, with alerts that are retried and survive restarts
- Certificate, DNS and domain registration details, and one warning per expiring certificate and channel
- Workspaces with viewers, editors and owners, invitation links, and OpenID Connect sign-in

## Deploy

You need a server with Docker Compose, port 443 open, and a domain name that points to its IPv4 address (an A record, no AAAA record). Caddy obtains and renews the HTTPS certificate; the app itself is not reachable from outside.

Port 80 is optional. If it is open, Caddy redirects `http://` visitors to HTTPS and has a second way to prove to the certificate authority that the domain is yours.

1. Download [compose.yaml](compose.yaml) and [Caddyfile](Caddyfile) into an empty folder on the server, and set the domain name, without `https://`. The app and Caddy both use it:

   ```
   echo MONITOR_HOST=monitor.example.com > .env
   ```

2. Create a key. It encrypts header values, request bodies, channel tokens and password hashes. Keep a copy outside this server.

   ```
   (umask 077 && openssl rand -base64 32 > monitor_key) && sudo chown 65532 monitor_key
   ```

   On Windows, in PowerShell:

   ```powershell
   $b = New-Object byte[] 32
   [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
   [IO.File]::WriteAllText("$PWD\monitor_key", [Convert]::ToBase64String($b))
   ```

   If you copy a key made on Windows to a Linux server, run `sudo chown 65532 monitor_key && sudo chmod 400 monitor_key` there.

3. Start, then read the setup link from the log and open it to create the first account:

   ```
   docker compose up -d
   docker compose logs monitor
   ```

   Each start prints a new link until the first account exists.

To update, run `docker compose pull && docker compose up -d`. To stay on one version, set `UPTIME_VERSION` in `.env` to a tag such as `sha-1a2b3c4`.

Each image has a signed record of the source and workflow it was built from:

```
gh attestation verify oci://ghcr.io/zateckar/uptime:latest --repo zateckar/uptime
```

### Try it on your own machine

```
openssl rand -base64 32 > monitor_key && chmod 644 monitor_key
docker run --rm -p 127.0.0.1:8080:8080 -v uptime:/data -v "$PWD/monitor_key:/key:ro" \
  -e MONITOR_KEY_FILE=/key -e MONITOR_HOST=localhost:8080 ghcr.io/zateckar/uptime
```

In PowerShell, make the key as shown above, then:

```powershell
docker run --rm -p 127.0.0.1:8080:8080 -v uptime:/data -v "${PWD}\monitor_key:/key:ro" -e MONITOR_KEY_FILE=/key -e MONITOR_HOST=localhost:8080 ghcr.io/zateckar/uptime
```

> If you lose the key, the app does not start, and stored header values, request bodies, channel tokens and passwords cannot be recovered.

## Settings

With compose.yaml, only `MONITOR_HOST` is needed, in the file `.env`. compose.yaml already sets the key file and the trusted proxy; add other settings under `environment:` of the `monitor` service. To run a certain version, set `UPTIME_VERSION` in `.env` to an image tag.

| Variable | Meaning | Default |
|---|---|---|
| `MONITOR_HOST` | Your domain name, such as `monitor.example.com`, with `:port` if it is not 443. People open the app at `https://` and this name; other names are refused. `localhost` uses `http://` | required |
| `MONITOR_KEY` or `MONITOR_KEY_FILE` | 32-byte key in base64, or a file with it | required |
| `MONITOR_LISTEN` | Address to listen on | `:8080` |
| `MONITOR_DB` | Database file. Use a local disk, not a network share | `/data/monitor.db` |
| `MONITOR_ALLOW_CIDRS` | Internal ranges that may be monitored, such as `10.0.0.0/8,192.168.1.0/24` | none |
| `MONITOR_DNS` | Resolver for HTTP checks. `auto` selects `public` unless `MONITOR_ALLOW_CIDRS` is set, in which case it selects `system` | `auto` |
| `MONITOR_TRUSTED_PROXIES` | Addresses of your reverse proxy, such as `172.31.250.2/32`. The app believes `X-Forwarded-For` only from these | none |
| `HTTPS_PROXY`, `NO_PROXY` | Proxy for alerts, sign-in and registration lookups. Checks always connect directly | none |

Private, loopback and link-local addresses are blocked unless you allow them, because anyone who can add a monitor could otherwise reach your internal network. Cloud metadata addresses stay blocked in any case.

To trust a private certificate authority, mount its certificates and set `SSL_CERT_DIR=/etc/ssl/certs:/your/folder`.

### DNS for HTTP checks

In public mode the monitor queries `1.1.1.1`, then `8.8.8.8` if needed, then the system resolver. Each public attempt has up to 400 ms. A server that times out without an address is skipped for five minutes. Single-label names and names under `.localhost`, `.local`, `.internal`, `.home.arpa`, `.lan` and `.corp` always use system DNS. Set `MONITOR_DNS=system` in Compose's `.env` for split DNS, confidential names or networks that block external DNS. Public mode can disclose other monitored and redirect hostnames to public resolvers.

Checks request IPv4 and IPv6 in parallel. After an IPv4 answer, the check waits up to 200 ms more for IPv6. If AAAA is absent or times out, later checks of that hostname on this monitor request only IPv4. This persists across restarts. Save the monitor to retry IPv6, including after a site moves to IPv6 only. Addresses themselves are looked up on every check.

The separate DNS validity panel uses system DNS for its full record inventory, including AAAA. Its daily and manual refreshes do not contribute to response times.

### Single sign-on (OpenID Connect)

Register this redirect address with your provider: `https://monitor.example.com/oidc/callback`.

| Variable | Meaning |
|---|---|
| `MONITOR_OIDC_ISSUER` | Issuer address, exactly as the provider writes it. Turns single sign-on on |
| `MONITOR_OIDC_CLIENT_ID` | Client ID |
| `MONITOR_OIDC_CLIENT_SECRET` or `..._SECRET_FILE` | Client secret. Leave it out for a public client |
| `MONITOR_OIDC_NAME` | Text on the button. Default: `Single sign-on` |
| `MONITOR_OIDC_ALLOW_SUBJECTS`, `_ALLOW_EMAILS`, `_ALLOW_DOMAINS`, `_ALLOW_GROUPS` | Who may sign in, separated by commas. A match in any list is enough. Without lists, new people need an invitation |

Emails and domains count only when the provider marks the address as verified. Groups come from the `groups` claim. Lists are checked at each sign-in; a session that has already started lasts up to 7 days. Signing in alone gives no access to a workspace: people also need an invitation.

## Who can see what

- **Everyone** sees only the workspaces they were invited to. For all others, the app answers "not found".
- **Viewers** can look at everything in their workspace, but change nothing.
- **Editors** can also change monitors and alert channels.
- **Owners** can also invite and remove people and change their roles.
- **The administrator**, who made the first account, can also create and delete workspaces. For this they see the name and size of every workspace, but not its monitors unless they are a member.

The top of each page shows your name and your role in the current workspace. An owner invites people on the Members page. To try an invitation yourself, open the link in a private window; otherwise you are still signed in as yourself.

## Your own reverse proxy

To use another proxy, remove `caddy` from compose.yaml and publish the app with `ports: ["127.0.0.1:8080:8080"]`. Keep `MONITOR_HOST` set to your domain name. The proxy must:

- end HTTPS and forward plain HTTP to port 8080
- pass on the original `Host` header; the app refuses other names
- set `X-Forwarded-For`, and be listed in `MONITOR_TRUSTED_PROXIES`. A proxy running directly on this server is `172.31.250.1/32`; one in a container has its own address. Otherwise everyone shares one sign-in limit, and a stranger could use it up

## Security

- **Sign-in limits per 15 minutes:** 10 attempts for one user name from one address, 30 from one address, 200 for one user name from anywhere. The last one does not apply to a browser that signed in with that name before, so strangers cannot lock its owner out. IPv6 addresses count per /48 network.
- **For your firewall:** each refused sign-in is logged as `sign-in from ADDRESS refused`, for tools such as fail2ban.
- **There is no second factor for passwords.** Use single sign-on with a provider that requires one, and keep a long random password for the administrator.
- **The container** has no shell, runs without root rights, and can write only to `/data`.
- **Updates:** a new image is built after every change, and the code is checked weekly for known vulnerabilities. Your server does not update itself.
- **Report a problem** privately through the Security tab of this repository.

## Back up and restore

Make a copy while the app runs:

```
(umask 077 && docker compose exec -T monitor /monitor backup - > backup.db)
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
(umask 077 && openssl rand -base64 32 > monitor_key_new) && sudo chown 65532 monitor_key_new
docker compose stop
docker compose run --rm -v "$PWD/monitor_key_new:/new:ro" -e MONITOR_NEW_KEY_FILE=/new monitor rotate-key
mv monitor_key_new monitor_key
docker compose up -d
```

Old backups still need the old key.

## What is stored, and for how long

Recent checks: 25 hours, 16 bytes each. Trends: 7, 30 and 90 days. Failures too short to become an incident: 90 days. Incidents and alerts: always. For 100 monitors checked every minute, the measurements take about 4 MB.

Alerts are delivered at least once: if the app is killed just after Slack or Telegram accepted a message, that message may be sent twice.

## Sending a request body

In **Add monitor** or **Edit monitor**, choose POST, PUT, PATCH, DELETE or OPTIONS and expand **Request body**. Enter up to 16 KiB of UTF-8 text. For JSON, add a `Content-Type` header with the value `application/json` under **Request headers**. Use an endpoint that is safe to call repeatedly. Both scheduled checks and **Check now** send the body.

The body is encrypted and hidden after saving. Leave the field blank to keep it, enter a replacement, or select **Remove stored body**. If the scheme, host or port changes, enter the body again or remove it.

## Reading the response time graph

The 24-hour, 7-day, 30-day and 90-day views group checks into 15 minutes, 2 hours, 6 hours and 24 hours respectively. The blue line shows the 95th percentile of successful checks in each group. The colours show the phases of that response. Hover over the graph for the group's time range, check count and timings.

The graph starts at the monitor's first check. A dot marks a result too brief to draw at that scale. A complete daily group can still be wider than a six-hour group on the 30-day graph.

## How often are monitor details updated?

Every HTTPS check examines the certificate. Every HTTP or HTTPS check resolves the host. **Check now** runs another check.

The **Domain** and **DNS** sections update every 24 hours. Failed DNS lookups retry after five minutes. Registration lookups use longer delays after failures. When a lookup fails, the section marks any retained details **Stale**. Expand a section to see the last successful check.

Editors and owners can use **Refresh Domain** or **Refresh DNS** on active monitors. Each button has a five-minute cooldown. Monitors in the same workspace share the domain cooldown once the registered domain is known.

Not every registry publishes registration details (RDAP). Domains under `.de`, `.io` and `.eu`, for example, show "Registry does not publish RDAP".

## Develop

Needs Go 1.27 and a C compiler.

```
export GOFLAGS="-mod=vendor -tags=$(cat build.tags)"
go vet ./... && go test -race ./...
MONITOR_HOST=localhost:8080 MONITOR_DB=./monitor.db MONITOR_KEY=$(openssl rand -base64 32) go run ./cmd/monitor
```

This makes a new key each time, so delete `monitor.db*` before the next start, or keep the key.

See the [architecture](docs/architecture.md) and [performance measurements, fuzzing and PGO evaluation](docs/performance.md).
