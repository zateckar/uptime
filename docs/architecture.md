# HTTP monitor: architecture

Status: approved 26 December 2026. Build plan: [superpowers/plans/2026-12-26-http-monitor.md](superpowers/plans/2026-12-26-http-monitor.md).
Chosen UI direction: [design/f-combined.html](design/f-combined.html). All proposals: [design/index.html](design/index.html).

## 1. Goal

One small container that watches HTTP(S) endpoints, explains failures (DNS, TCP, TLS, server or content), and tells the right people once.

**Not goals for v1:** browser or multi-step checks, multiple probe locations, high availability, public status pages, email alerts, a public API.

## 2. Stack

| | A. Go (recommended) | B. Node 26 | C. Rust |
|---|---|---|---|
| Third-party packages | **1** (`mattn/go-sqlite3`) | 0 (`node:sqlite`) | dozens, including transitive crates |
| Image | 16.4 MB measured, distroless | well over 100 MB; ships the runtime | about 10 MB |
| Phase timings, TLS details, HTML templates, JWT signature primitives | standard library | mostly built in; templates by hand | crates |
| SQLite | C library compiled into the binary | built in, synchronous: slow queries block checks | crate |
| Vendoring | built in: `go mod vendor` | nothing to vendor | `cargo vendor`, large tree |

**Pick: Go.** Node has fewer packages, but its runtime makes the image roughly ten times larger. Rust saves little space and costs far more dependencies.

Evidence: a stripped Linux binary with `net/http`, TLS, templates, HKDF, PBKDF2 and time zones measured 9.57 MB with Go 1.27.5. The finished image measures 16.4 MB with SQLite, our code and the distroless base (CA certificates, time zones). `go-sqlite3` v1.14.55 has no dependencies of its own and contains the SQLite C source.

### C++ with cpp-httplib, considered

Checked against [cpp-httplib](https://github.com/yhirose/cpp-httplib) v0.72.0 (18 December 2026).

**For**
- A single MIT-licensed header, trivial to vendor, containing both a server and a client.
- SQLite's C API is called directly, with no binding at all.
- Probably the smallest image and memory use: an estimated 4-8 MB with Mbed TLS, against 16.4 MB for Go. Not measured.
- Its blocking, thread-pool model is fine for this app's web traffic.

**Against**
- **It does not solve the main problem.** The client documents no DNS, TCP, TLS or TTFB timings. We would write the probe ourselves on sockets and a TLS library, leaving cpp-httplib to serve pages and send alerts.
- **More dependencies, not fewer.** Go's standard library covers TLS, JSON, HTML escaping and signature checks. C++ needs a TLS library (OpenSSL, Mbed TLS or wolfSSL) and a JSON parser vendored, and template escaping written by hand.
- **HTTP/1.1 only.** The probe could not use HTTP/2, as browsers do. Go's client negotiates it automatically.
- **Memory safety.** The app parses hostile input: responses, certificates, JSON and redirects. In C++ a parsing bug can become remote code execution; in Go it is normally a contained error.
- **Patching.** At least eight security advisories were published between May and October 2026, four of them high severity. They include cookies kept on cross-origin redirects and skipped certificate checks for IP hosts with Mbed TLS or wolfSSL. They are fixed openly, but each one means a vendored update, as do those of the TLS library.
- **More code** for OIDC, encryption and concurrency, all of it security-sensitive.

**Decided: Go.** C++ saves perhaps 8-12 MB and costs more dependencies, more code and more risk. Choose it only if image or memory size is a hard limit, or your team maintains C++ and not Go.

### Not used

No web framework, router, ORM, migration tool, JWT/OIDC library, CSS framework, icon set, web font or chart library.

## 3. Shape

One process, one SQLite file, one volume.

```
 browser ──HTTPS──> your reverse proxy ──HTTP──> monitor :8080
                                                  │
   ┌──────────────────────────────────────────────┴─────────────┐
   │ web        pages, forms, sessions, OIDC                    │
   │ scheduler  due checks ─> worker pool ─> probe ─> evaluate  │
   │ outbox     Slack / Telegram delivery and retry             │
   │ enrich     DNS snapshots, RDAP cache                       │
   │ janitor    rollups, retention, expired sessions            │
   │ store      hand-written SQL, 1 writer + read pool, WAL     │
   └──────────────────────────────┬─────────────────────────────┘
                           /data/monitor.db
```

```
cmd/monitor/        main: serve, healthcheck, backup, restore, rotate-key, reset-password
internal/store/     SQL, numbered .sql migrations (embedded)
internal/probe/     resolver, dialer, redirect policy, timing, TLS capture
internal/engine/    scheduler, incident state machine, rollups
internal/alert/     outbox, slack, telegram
internal/enrich/    dns, rdap
internal/auth/      passwords, sessions, oidc, invitations, roles
internal/secret/    encryption at rest
internal/variables/ workspace variables, reference expansion and destination rules
internal/web/       handlers, templates/, app.css, app.js (all embedded)
vendor/             committed
Dockerfile
```

## 4. How a check works

1. **DNS.** Resolve the host or reuse an unexpired answer. Check every address against the network policy on each use.
2. **TCP.** Dial the exact numeric address that was checked. If all cached addresses fail, invalidate the entry and retry once after resolving and validating the new addresses. This happens before sending any HTTP request.
3. **TLS.** Capture the certificate and verify it inside the handshake. An expired or untrusted certificate is still recorded, but no request or header is sent.
4. **Request.** TTFB runs from request written to first response byte.
5. **Download.** Read at most 2 MiB, then test the status range and keyword.

Every check opens a new connection, so all phases are real. One timeout covers the whole check and must be shorter than its interval. Trend groups wait for at least the configured timeout plus one minute before finalization.

**Request bodies** are optional for POST, PUT, PATCH, DELETE and OPTIONS. The form normalises line endings to LF and accepts up to 16 KiB of UTF-8 text. The probe sends the text without parsing it or inferring a content type. Changing the body invalidates in-flight results and closes any open outage for the old settings.

**Redirects** are off, or followed up to a limit (default 5). Each hop passes the network policy again. HTTPS to HTTP is refused. Custom headers are dropped when the origin changes. A redirect to GET (301, 302 or 303) drops the body and its content headers. A 307 or 308 replays a body only within the same origin and fails the check if replay would send it elsewhere. The five phases describe the final hop. Earlier hops appear as a separate "redirects" time.

**Network policy.** Private, loopback and link-local addresses are blocked by default. The operator opens internal ranges with `MONITOR_ALLOW_CIDRS=10.0.0.0/8`. Cloud metadata addresses stay blocked regardless.

**Proxies.** Checks connect directly; through a proxy, the DNS, TCP and TLS times would describe the proxy. Alerts, OIDC and RDAP honour `HTTPS_PROXY`.

**Scheduling.** Minimum interval is 30 s, with stable jitter, 32 concurrent checks, and never two at once for one monitor. After downtime of the app itself, each monitor is checked once; missed checks are recorded as gaps, not failures. Gaps count neither as downtime nor as available time. A run of failures that had not become an incident ends at the gap; an open incident lasts until the next passing check.

## 5. Incidents and alerts

```
 up ──fail──> failing (n < threshold) ──n = threshold──> down: open incident
  ^                 │ success                             │ success
  └─────────────────┴──────────── close incident <────────┘
```

- The result, monitor state, incident change and outgoing alerts are written in **one transaction**. A crash cannot lose an alert or open a second incident.
- A unique partial index allows one open outage per monitor.
- **Retries:** 30 s, doubling to 1 h, for 24 h. `Retry-After` is honoured. A permanent rejection, such as a bad token, stops at once. Pending alerts survive restarts.
- **Guarantee:** at least once. A crash after Slack accepts a message but before we record it can produce a duplicate.
- **Delivery log:** every alert with its time, number of attempts, last response code or short error, and next attempt. Kept indefinitely. Secrets are redacted.
- **Certificate expiry:** warns 14 days ahead (configurable). A unique key on `(monitor, channel, fingerprint)` in the alerts table means one warning per certificate; a renewed certificate starts afresh.

## 6. Storage: as little as possible

| Data | Format | Kept |
|---|---|---|
| Recent checks | 16 or 28 bytes each, packed into one row per monitor and hour | 7 days |
| 7-day trend | 15-minute groups computed from recent checks | 7 days |
| 30-day trend | one row per hour | 30 days |
| 90-day trend | one row per 3 hours | 90 days |
| Outages below the alert threshold | one small row each | 90 days |
| **Incidents and alerts** | one small row each | **indefinitely** |

**A recent check** normally uses eight 16-bit numbers including the second within the hour, DNS, TCP, TLS, TTFB, download, redirect time, and the status or error code. If any phase exceeds 65,535 ms, the high bit of the seconds offset marks six 32-bit phase durations. The offset and status remain 16-bit. Database version 7 prevents older binaries from misreading mixed-width records. Existing history needs no rewrite.

**A trend row** holds check and failure counts plus three successful checks selected by total duration at nearest-rank p50, p95 and maximum. The payload stores three packed checks (48 to 84 bytes total) with second offsets relative to the UTC group start. Each representative preserves its timestamp, status and phases. New tiers use the existing blob column. Older p95-only groups remain readable until expiry when finer data is incomplete. Other metrics show gaps for these periods.

The graph reads saved periods first and only decodes recent checks for the remaining periods. Groups use UTC boundaries. Readouts show the period in the user's time zone, clipped at the monitor's first check and the current time. The same start time limits the availability calculation.

**An outage** runs from the first failed check to the next successful one. If it reaches the alert threshold it becomes an incident; it is the same row with an "opened" time. Outages draw the red marks on the graph and give availability and downtime.

**Measured** with SQLite, 100 monitors checked every minute:

| | Size |
|---|---|
| Earlier proposal (7 days of rows, hourly histograms) | 70.6 MB |
| **This design: recent checks and all trends** | **29.16 MiB** |
| Added by 10,000 incidents with 40,000 alerts | 2.1 MB |

Measurements stop growing after 90 days. Only incidents and alerts keep growing, at about 225 bytes per incident with four alerts.

**Also left out:** response bodies and headers, message text (alerts are rendered from the incident when sent), a row per delivery attempt (only the count and last result), raw RDAP and certificate data, old DNS snapshots, and the audit log from the first draft.

**File size:** space from expired rows is returned to the disk (incremental auto-vacuum), and the write-ahead log is capped at 4 MB. The log comes on top of the figures above.

**Deleting a monitor** removes its settings, secrets and measurements but keeps its name, incidents and alerts. Deleting a channel erases its token and keeps its name. Deleting a workspace deletes everything in it, after confirmation.

## 7. DNS and domain registration

- **DNS snapshot** includes A, AAAA, CNAME, NS, MX, TXT, resolver and lookup time. A successful snapshot is due again after 24 hours. A failed or partial lookup retains the previous complete answer and is due again after five minutes. The worker checks for due jobs at startup and a minute after each batch, and wakes on saves or manual requests.
- **HTTP probe DNS** uses a separate in-memory cache of up to 2,048 entries scoped to the workspace, hostname and address family policy. Concurrent misses share a lookup. Go's resolver does not expose record TTLs. The configured lifetime defaults to five minutes and zero disables reuse. Up to eight background workers refresh active entries after 80% of that lifetime. Failed refreshes never extend expiry. The DNS panel displays the latest actual lookup separately from the daily snapshot and chart timing.
- **Manual refresh** uses editor-only POSTs on active monitors and the existing background workers. Each monitor has separate DNS and domain cooldowns of five minutes. Known registered domains share the domain cooldown within a workspace. Manual requests bypass the usual lookup interval. Registry discovery still uses the cached IANA list.
- **RDAP:** server found through the IANA bootstrap file, cached 24 h with backoff after errors. The registered domain is found by asking for parent names, so no public-suffix list is needed.
- **Limit:** not every registry publishes RDAP. The current IANA file includes `.com`, `.org` and `.cz`, but not **`.de`, `.io` or `.eu`**. Those show "Registry does not publish RDAP". WHOIS is not used as a fallback.

## 8. Security

**Encryption at rest.** A 32-byte master key comes from `MONITOR_KEY_FILE` or `MONITOR_KEY`. HKDF derives a key per purpose; values use AES-256-GCM bound to their row, so ciphertext cannot be moved between rows. This covers variables, custom header values, request bodies, channel configuration and password hashes. The app will not start with a missing or wrong key. `rotate-key` re-encrypts everything.

> Losing the key means losing those values. Back it up separately from the database.

**Workspace variables.** Schema 8 adds variables, variable_refs and monitor_addresses. The application binds encrypted values to the workspace, variable ID and secret flag. It tracks references in the same transaction as the consumer. A rename or rotation revalidates and updates affected consumers atomically, advances monitor revisions and invalidates their DNS caches. The public address used for DNS and domain inventory masks secret substitutions. Checks resolve the original template from the same snapshot as the credentials. Templated channel deliveries validate resolved fields and suppress remote error detail.

**Reveal.** Owners submit a separate random key for one value over a protected POST. Its configured SHA-256 verifier authorizes disclosure in the UI. The service logs the outcome without values and limits failed attempts. It returns plain text with no-store. The browser clears the dialog after 30 seconds, on dismissal or when hidden. The same verification allows a change of destination rules without re-entering the value. Unattended use and key rotation still rely on the master key.

**Passwords.** PBKDF2-HMAC-SHA-256 with 600,000 iterations and a per-user salt, then encrypted. Argon2id resists GPUs better but adds `golang.org/x/crypto`; encryption means a stolen database alone cannot be cracked. Sign-in is limited per address and user name, so strangers can neither guess for long nor lock someone out.

**Sessions.** Random 256-bit token in a `__Host-` cookie; only its SHA-256 is stored. 12 h idle, 7 days absolute. Users can revoke any session; a password change revokes the others.

**Web.** Strict CSP with no inline script, automatic template escaping, and Go's `CrossOriginProtection` against CSRF. HTTPS is required except on localhost. Requests for other host names are refused. The client's address comes from `X-Forwarded-For` only when the proxy is trusted.

**OIDC.** Discovery, PKCE S256, state, nonce, and JWKS with refetch on an unknown key. Accepts RS256, PS256 and ES256; never `none` or HMAC. Validates issuer, audience, `azp`, expiry, issue time and nonce. Accounts are keyed by `(issuer, subject)`, never matched by email. Optional allowlists cover subjects, verified emails, email domains and groups; without one, new people need an invitation. One provider, configured by environment variables.

## 9. Workspaces and roles

| | Viewer | Editor | Owner |
|---|---|---|---|
| See monitors, incidents, delivery log | yes | yes | yes |
| Change, pause, run monitors | | yes | yes |
| Manage alert channels | | yes | yes |
| Reference workspace variables | | yes | yes |
| Manage variables and reveal with a separate key | | | yes |
| Members, invitations, workspace settings | | | yes |

- Every workspace query takes the workspace ID, and composite foreign keys stop a monitor from referencing another workspace's channel. Unknown and forbidden IDs both return 404.
- The last owner cannot leave or be demoted.
- The first user is created through a one-time setup link in the container log and is the instance administrator, who creates workspaces.
- **Invitations:** 256-bit token, stored hashed, shown once, valid 72 h, consumed atomically. The owner copies the link; there is no email. The recipient creates a local account, or signs in with an existing local or OIDC account. An invitation can be bound to one email address.
- OIDC sign-in alone grants no workspace. The user sees "Ask an owner for an invitation".

## 10. Data model

```
users  identities  sessions  oidc_flows
workspaces  memberships  invitations
monitors  monitor_headers  monitor_channels  monitor_addresses
variables  variable_refs
recent  trend  outages
channels  alerts
certificates  dns  domains  refreshes
meta
```

- `outages` holds incidents too. `alerts` is the outbox and the delivery log in one table: a row with a next-attempt time is pending.
- `meta` holds the key check, the setup token's hash and the list of RDAP servers.
- `certificates` tracks the last certificate seen, the last successful verification and whether the latest HTTPS check received a certificate. `dns` separates the last attempt from the last successful snapshot and its last change. `domains` is shared by monitors on the same domain. `refreshes` stores at most one manual request per monitor and lookup type, including pending status and cooldown.
- Schema upgrades run in a transaction. Version 2 adds refresh tracking. Version 3 saves `monitors.first_check` once per monitor so the graph retains its start time after raw checks expire. For older databases it uses the earliest raw check when available and falls back to creation time when earlier history may have been aggregated. Version 4 adds the nullable encrypted column `monitors.request_body`. Existing monitors continue sending no body. Version 5 adds `monitors.revision`, initially 1. Each saved edit increments it. The scheduler reads the target and secrets in one snapshot. The writer discards results for deleted, paused or superseded monitors without decrypting the same settings again.
- Times are Unix seconds. Tables read by key have no separate row ID.

SQLite runs in WAL mode with foreign keys on. Each of the eight read connections caches up to 64 statements. A rollup reads only completed periods after the latest saved period for that monitor and tier. `/data` must be a local disk, not a network share. `monitor backup` makes a consistent copy while running; `monitor restore` checks a backup and its key before it replaces the database.

## 11. Pages and JavaScript

Design F: a Windows admin-console look with the Task Manager layout.

- **Workspace pages:** Monitors, Incidents and alerts, Alert channels, Variables, Members.
- **Monitor list:** name, state and a heartbeat of the last 30 checks. Beats are equal in size: pale green for passed, strong red for failed, grey while paused. The state is always written beside them, so colour is not the only cue. Hovering a beat shows its time and result. Problems sort first.
- **Monitor page:** one page without tabs: response-time graph; Certificate, Domain and DNS beside availability and downtime; then incidents and alerts.
- **Response-time graph:** individual checks for 1, 6 and 24 hours (default 24), or a line for the selected statistic in each longer period, over pale layers showing its DNS, TCP, TLS, TTFB and download share. An outage is a red mark across the full height, as wide as it lasted and at least 3 px; no response time is drawn under it. If a monitor follows redirects, their time is a sixth, grey layer.
- **Certificate, Domain and DNS** show validity or resolution status in the closed row. Earlier details retained after a failure are marked stale. Expanding a section shows the last successful check, when known.
- **Workspaces and Account** carry the selected workspace in the `ws` query parameter. Navigation uses the user's current memberships and falls back to the first membership if necessary. Access to workspace routes is checked independently.
- **Incidents and alerts:** one list. Each alert sits under the incident or expiry warning that caused it, with attempts, result and next retry. This is the delivery log.
- **No results table.** Individual results are still stored, and appear as heartbeats.

Pages are complete HTML with real URLs and forms. One hand-written `app.js`, target under 3 KB, refreshes live regions every 15 s, opens edit forms in a dialog and adds optional keyboard navigation. Monitor pages load a separate versioned `chart.js`. It draws compact numeric series with reusable SVG paths, keeps the peak per pixel and retains every sample for inspection. Dragging to a window of up to 24 hours in the retained week loads individual checks through the workspace-scoped monitor route with `samples=1&from=…&to=…`. A linked static SVG view supports browsers without JavaScript. A successful dialog POST returns a 204 with the destination in `Location`, so the browser loads it only once. Ordinary forms keep the 303 redirect.

Selecting a monitor requests its detail alone. On refresh the browser sends the previous versions in `X-Live`. After checking access, the server reads fresh data and compares the template inputs for the detail, sidebar and footer separately. Only changed sections run their templates. If all inputs match, the response is an empty 204. The chart version excludes clock ticks. The browser sends the series key and last timestamp in `X-Chart` to refresh the leading edge and changed tail while preserving the SVG and zoom. Polling pauses in hidden tabs and while editing. No rendered pages or per-tab state are stored on the server.

Versioned static assets are immutable. Private HTML uses `no-store`. On authenticated HTML GETs, the `app` entry in `Server-Timing` measures server work through rendering and compression, before writing the response. Run `go test ./internal/web -run '^$' -bench BenchmarkPages -benchmem` to measure the signed-in handler without network latency.

## 12. Image

- Multi-stage build: static musl binary, then Google's `distroless/static` base, which adds CA certificates and a non-root user but no shell.
- GitHub Actions tests each change, starts the image and checks it, then publishes it to `ghcr.io` with a signed build record.
- Runs as a non-root user with a read-only root filesystem; only `/data` is writable.
- `HEALTHCHECK` calls `monitor healthcheck`, so no shell or curl is needed.
- Builds offline from `vendor/` once the pinned base image is present.
- A private CA can be mounted with `SSL_CERT_DIR`.

```
docker run -d -p 8080:8080 -v monitor:/data \
  -e MONITOR_HOST=monitor.example.com \
  -e MONITOR_KEY_FILE=/run/secrets/monitor_key \
  -v ./monitor_key:/run/secrets/monitor_key:ro monitor
```

## 13. Testing

The Go suite covers probe tests against local servers (slow phases, bad certificates, redirect traps, rebinding), OIDC tests against a fake provider with forged tokens, crash-and-restart tests for incidents and the outbox, and a cross-workspace test over every route.

Go tests run the fuzz seeds on every build. The weekly workflow also fuzzes check history, web requests, probe responses and registry data for 15 seconds each. See [measurements and reproduction steps](performance.md).

## 14. Build order

1. Store, encryption, local sign-in, workspaces, UI shell
2. Probe, scheduler, results, trends
3. Incidents, Slack, Telegram, delivery log
4. TLS, DNS and RDAP details, expiry warnings
5. OIDC, invitations
6. Image hardening, backup, documentation

Each step ends in a runnable image.

## 15. Defaults in use

| # | Question | Default |
|---|---|---|
| 1 | Will you monitor internal addresses? | Blocked until you list the ranges |
| 2 | PBKDF2, or Argon2id with one more package? | PBKDF2 |
