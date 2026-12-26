# HTTP Monitor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a single-container HTTP(S) monitor with phase timing, durable incidents, Slack/Telegram alerts, workspaces and OIDC, using one third-party package.

**Architecture:** One Go process serves HTML, schedules checks and delivers alerts, with all state in one SQLite file. Each check commits its result, outage change and outgoing alerts in one transaction. Recent checks are packed 16 bytes each; trends are computed from them before they expire.

**Tech Stack:** Go 1.27, `github.com/mattn/go-sqlite3` v1.14.55, `html/template`, hand-written SQL, CSS and one small JS file. Docker `FROM scratch`.

**Spec:** [docs/architecture.md](../../architecture.md). Visual reference: [docs/design/f-combined.html](../../design/f-combined.html), with `docs/design/shared/`.

## Global Constraints

- The only `require` in `go.mod` is `github.com/mattn/go-sqlite3 v1.14.55`. `vendor/` is committed. Module name: `monitor`.
- No ORM, web framework, router, JWT/OIDC library, CSS framework, web font, icon set or chart library.
- Build tags for every build and test: `sqlite_omit_load_extension netgo osusergo`. Set them with `GOFLAGS=-mod=vendor "-tags=sqlite_omit_load_extension,netgo,osusergo"`.
- Every page works without JavaScript. `app.js` is under 3 KB. CSP: `default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`. So no inline scripts, `style=""` or `<style>`.
- Add the OIDC issuer origin to `form-action` when OIDC is on; browsers apply it to redirects after a form post.
- Times are Unix seconds in UTC in the database, shown in the user's time zone.
- Secrets (header values, channel tokens, password hashes) are stored only through `secret.Box`, never logged and never rendered.
- Every query on workspace data filters by workspace ID. Unknown and forbidden IDs both return 404.
- Measurements for 100 monitors at 60 s stay under 5 MB. Incidents and alerts are never deleted by retention.
- UI copy is sentence case and says what happened and what to do next.
- Tests use only `testing`, `httptest` and in-process fakes. No test reaches the internet.
- Each task ends with `go vet ./... && go test ./...` passing, then a commit.

## Review Focus

1. **IPv6 address first, but the container has no IPv6** (Docker's default): try the next address instead of reporting an outage. Test in Task 6.
2. **App stopped for hours or days:** the graph shows a gap, not an outage, and finished trend periods are saved before raw checks expire. Test in Task 8.
3. **Monitor paused or edited during an outage:** the outage ends without a false "recovered" alert. Test in Task 9.
4. **Keyword with `HEAD`, or a keyword in a compressed response:** the first is refused in the form; the second matches the decompressed text. Tests in Tasks 5 and 7.
5. **International domain names** such as `https://müller.example`: the form asks for the `xn--` form instead of the monitor failing with a DNS error. Test in Task 5.

## Files

```
cmd/monitor/main.go            commands: serve, healthcheck, backup, rotate-key
internal/config/config.go      environment variables
internal/secret/secret.go      HKDF + AES-GCM
internal/store/store.go        open, migrate, transactions
internal/store/schema.sql      embedded schema
internal/check/check.go        Check record: packing, codes, percentile  (no imports from this module)
internal/probe/{policy,resolve,probe,redirect}.go
internal/monitors/monitors.go  monitor settings: validate, load, save
internal/engine/{record,scheduler,trend}.go
internal/alert/{outbox,slack,telegram,message}.go
internal/enrich/{cert,dns,rdap}.go
internal/auth/{password,session,role,invite,oidc,jwt}.go
internal/web/{server,middleware,render}.go, one file per page, chart.go
internal/web/templates/*.html, internal/web/static/{app.css,app.js}
Dockerfile  compose.yaml  README.md  .gitignore  .dockerignore
```

---

## Milestone 1: sign in to an empty app

### Task 1: Configuration and encryption

**Files:** Create `go.mod`, `.gitignore`, `internal/config/config.go`, `internal/secret/secret.go`, and tests beside each.

**Interfaces (produces):**
```go
// config
type Config struct {
    URL *url.URL; Listen, DB string; Key []byte
    AllowCIDRs []netip.Prefix; OIDC *OIDC // nil when MONITOR_OIDC_ISSUER is empty
}
type OIDC struct { Issuer, ClientID, ClientSecret, Name string; Subjects, Emails, Domains, Groups []string }
func Load(getenv func(string) string) (Config, error)
// secret
type Box struct{ /* master key */ }
func New(key []byte) (*Box, error)                                  // requires exactly 32 bytes
func (b *Box) Seal(purpose, row string, plain []byte) []byte
func (b *Box) Open(purpose, row string, sealed []byte) ([]byte, error)
```

Variables: `MONITOR_URL` (required), `MONITOR_KEY` or `MONITOR_KEY_FILE` (base64 of 32 bytes, exactly one), `MONITOR_LISTEN` (`:8080`), `MONITOR_DB` (`/data/monitor.db`), `MONITOR_ALLOW_CIDRS`, `MONITOR_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET` or `_CLIENT_SECRET_FILE`, `_NAME` (button text, default `Single sign-on`), `_ALLOW_SUBJECTS`, `_ALLOW_EMAILS`, `_ALLOW_DOMAINS`, `_ALLOW_GROUPS`. Lists are comma-separated.

- [ ] **Step 1: Set up the repository.** `git init`; `go mod init monitor`; `.gitignore` covers `/monitor`, `*.db*`, `/monitor_key`. Commit `docs/` first.
- [ ] **Step 2: Write failing tests**
  - `TestLoadRejects`: missing URL; `http://` URL unless the host is `localhost` or a loopback IP; no key; both key variables; a 31-byte key. Each error names the variable.
  - `TestSealOpen`: round trip works; two seals of one text differ; opening with another purpose, another row, another key or one flipped byte returns an error.
- [ ] **Step 3: Run** `go test ./internal/config ./internal/secret`. Expected: build failure.
- [ ] **Step 4: Implement.** Derive a key per purpose with `hkdf.Key(sha256.New, master, nil, "monitor/"+purpose, 32)`. Sealed layout: 12-byte random nonce, then ciphertext. Additional data: `purpose + "\x00" + row`.
- [ ] **Step 5: Run tests** (expect PASS) **and commit** `feat: configuration and encryption at rest`.

### Task 2: Database

**Files:** Create `internal/store/store.go`, `schema.sql`, `store_test.go`; create `vendor/`.

**Interfaces (produces):**
```go
type DB struct { R, W *sql.DB }                          // W has one connection
func Open(path string, box *secret.Box) (*DB, error)     // migrates, then checks the key
func (d *DB) Tx(ctx context.Context, f func(*sql.Tx) error) error  // on W, BEGIN IMMEDIATE
func (d *DB) Close() error
var ErrWrongKey = errors.New("...")
```

Schema version 1, tracked with `PRAGMA user_version`:

```sql
CREATE TABLE meta(k TEXT PRIMARY KEY, v BLOB) WITHOUT ROWID;
CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, login TEXT UNIQUE COLLATE NOCASE, email TEXT,
  pw BLOB, admin INT NOT NULL DEFAULT 0, tz TEXT NOT NULL DEFAULT 'UTC', created INT NOT NULL);
CREATE TABLE identities(issuer TEXT, subject TEXT, user_id INT NOT NULL REFERENCES users ON DELETE CASCADE,
  PRIMARY KEY(issuer, subject)) WITHOUT ROWID;
CREATE TABLE sessions(hash BLOB PRIMARY KEY, user_id INT NOT NULL REFERENCES users ON DELETE CASCADE,
  created INT NOT NULL, seen INT NOT NULL, agent TEXT) WITHOUT ROWID;
CREATE TABLE oidc_flows(state BLOB PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL,
  invite BLOB, expires INT NOT NULL) WITHOUT ROWID;
CREATE TABLE workspaces(id INTEGER PRIMARY KEY, name TEXT NOT NULL, created INT NOT NULL);
CREATE TABLE memberships(workspace_id INT REFERENCES workspaces ON DELETE CASCADE,
  user_id INT REFERENCES users ON DELETE CASCADE, role INT NOT NULL CHECK(role BETWEEN 1 AND 3),
  PRIMARY KEY(workspace_id, user_id)) WITHOUT ROWID;                       -- 1 viewer, 2 editor, 3 owner
CREATE TABLE invitations(hash BLOB PRIMARY KEY, workspace_id INT NOT NULL REFERENCES workspaces ON DELETE CASCADE,
  role INT NOT NULL CHECK(role BETWEEN 1 AND 3), email TEXT, expires INT NOT NULL) WITHOUT ROWID;
CREATE TABLE monitors(id INTEGER PRIMARY KEY, workspace_id INT NOT NULL REFERENCES workspaces ON DELETE CASCADE,
  name TEXT NOT NULL, url TEXT NOT NULL, method TEXT NOT NULL, every INT NOT NULL, timeout INT NOT NULL,
  expect TEXT NOT NULL, keyword TEXT NOT NULL DEFAULT '', redirects INT NOT NULL, threshold INT NOT NULL,
  cert_days INT NOT NULL, domain TEXT, created INT NOT NULL, paused INT, deleted INT, UNIQUE(workspace_id, id));
CREATE TABLE monitor_headers(monitor_id INT REFERENCES monitors ON DELETE CASCADE, name TEXT COLLATE NOCASE,
  value BLOB NOT NULL, PRIMARY KEY(monitor_id, name)) WITHOUT ROWID;
CREATE TABLE channels(id INTEGER PRIMARY KEY, workspace_id INT NOT NULL REFERENCES workspaces ON DELETE CASCADE,
  kind INT NOT NULL, name TEXT NOT NULL, config BLOB, deleted INT, UNIQUE(workspace_id, id));  -- 1 Slack, 2 Telegram
CREATE TABLE monitor_channels(workspace_id INT NOT NULL, monitor_id INT, channel_id INT,
  PRIMARY KEY(monitor_id, channel_id),
  FOREIGN KEY(workspace_id, monitor_id) REFERENCES monitors(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY(workspace_id, channel_id) REFERENCES channels(workspace_id, id) ON DELETE CASCADE) WITHOUT ROWID;
CREATE TABLE recent(monitor_id INT REFERENCES monitors ON DELETE CASCADE, hour INT, checks BLOB NOT NULL,
  PRIMARY KEY(monitor_id, hour)) WITHOUT ROWID;
CREATE TABLE trend(monitor_id INT REFERENCES monitors ON DELETE CASCADE, tier INT, at INT, n INT NOT NULL,
  failed INT NOT NULL, p95 BLOB, PRIMARY KEY(monitor_id, tier, at)) WITHOUT ROWID;
CREATE TABLE outages(id INTEGER PRIMARY KEY, monitor_id INT NOT NULL REFERENCES monitors ON DELETE CASCADE,
  started INT NOT NULL, ended INT, opened INT, fails INT NOT NULL, code INT NOT NULL,
  by_pause INT NOT NULL DEFAULT 0);
CREATE INDEX outages_by_monitor ON outages(monitor_id, started);
CREATE UNIQUE INDEX outages_current ON outages(monitor_id) WHERE ended IS NULL;
CREATE TABLE alerts(id INTEGER PRIMARY KEY, monitor_id INT NOT NULL REFERENCES monitors ON DELETE CASCADE,
  channel_id INT NOT NULL REFERENCES channels ON DELETE CASCADE, outage_id INT REFERENCES outages ON DELETE CASCADE,
  kind INT NOT NULL, created INT NOT NULL, done INT, attempts INT NOT NULL DEFAULT 0, next_at INT, code INT,
  error TEXT, fingerprint BLOB, cert_end INT);                             -- 1 down, 2 recovered, 3 certificate
CREATE INDEX alerts_due ON alerts(next_at) WHERE next_at IS NOT NULL;
CREATE INDEX alerts_by_outage ON alerts(outage_id) WHERE outage_id IS NOT NULL;
CREATE UNIQUE INDEX alerts_cert ON alerts(monitor_id, channel_id, fingerprint) WHERE fingerprint IS NOT NULL;
CREATE TABLE certificates(monitor_id INTEGER PRIMARY KEY REFERENCES monitors ON DELETE CASCADE, seen INT NOT NULL,
  not_before INT, not_after INT, subject TEXT, issuer TEXT, sans TEXT, serial TEXT, protocol TEXT, cipher TEXT,
  fingerprint BLOB, error TEXT);
CREATE TABLE dns(monitor_id INTEGER PRIMARY KEY REFERENCES monitors ON DELETE CASCADE, checked INT NOT NULL,
  changed INT NOT NULL, ms INT NOT NULL, resolver TEXT, answer TEXT, error TEXT);
CREATE TABLE domains(name TEXT PRIMARY KEY, registrar TEXT, created INT, updated INT, expires INT, statuses TEXT,
  nameservers TEXT, checked INT, next_at INT NOT NULL, fails INT NOT NULL DEFAULT 0, error TEXT) WITHOUT ROWID;
```

- [ ] **Step 1: Add the dependency.** `go get github.com/mattn/go-sqlite3@v1.14.55`, then `go mod vendor`.
- [ ] **Step 2: Write failing tests**
  - `TestOpenTwice`: reopening keeps data and `user_version` is 1.
  - `TestWrongKey`: a second key returns `ErrWrongKey`.
  - `TestTenantForeignKey`: linking workspace 1's monitor to workspace 2's channel fails.
  - `TestOneOpenOutage`: a second row with `ended IS NULL` for one monitor fails.
  - `TestPragmas`: `foreign_keys=1`, `journal_mode=wal`, `auto_vacuum=2`, `busy_timeout=5000`.
- [ ] **Step 3: Implement.** Set `auto_vacuum=INCREMENTAL` before creating tables. Per connection: `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`, `journal_size_limit=4194304`. Key check: `meta['key_check']` holds a sealed constant. `R` opens with `mode=ro`.
- [ ] **Step 4: Run tests** (expect PASS) **and commit** `feat: database schema`, including `vendor/`.

### Task 3: Passwords, sessions and roles

**Files:** Create `internal/auth/{password,session,role}.go` and tests.

**Interfaces (produces):**
```go
type User struct { ID int64; Name, Login, Email, TZ string; Admin bool }
type Role int  // None 0, Viewer 1, Editor 2, Owner 3
type Auth struct { DB *store.DB; Box *secret.Box; Now func() time.Time }
var ErrBadLogin, ErrThrottled, ErrLastOwner, ErrWeakPassword error
func (a *Auth) CreateLocal(tx *sql.Tx, name, login, password string, admin bool) (int64, error)
func (a *Auth) Login(ctx context.Context, login, password string) (User, error)
func (a *Auth) SetPassword(ctx context.Context, userID int64, old, new string, keep []byte) error
func (a *Auth) StartSession(ctx context.Context, userID int64, agent string) (token string, err error)
func (a *Auth) Session(ctx context.Context, token string) (User, []byte /*hash*/, error)
func (a *Auth) Revoke(ctx context.Context, userID int64, hash []byte) error
func (a *Auth) RoleIn(ctx context.Context, userID, workspaceID int64) (Role, error)
func (a *Auth) SetRole(ctx context.Context, workspaceID, userID int64, r Role) error   // None removes
func (a *Auth) SetupToken(ctx context.Context) (string, error) // "" once a user exists; new token per start, hash in meta
```

- [ ] **Step 1: Write failing tests**
  - `TestPassword`: the stored value does not contain the PBKDF2 output; right password passes; wrong password and unknown login both return `ErrBadLogin`; under 12 characters returns `ErrWeakPassword`.
  - `TestThrottle`: after 10 failures in 15 minutes the 11th attempt returns `ErrThrottled`, even with the right password; it clears after 15 minutes.
  - `TestSessionExpiry`: valid at 11 h 59 min idle, invalid at 12 h; invalid at 7 days even if used; the token itself appears nowhere in the database file.
  - `TestPasswordChangeRevokesOthers`: only the `keep` session survives.
  - `TestRevokeOnlyOwn`: a user cannot revoke another user's session.
  - `TestLastOwner`: demoting or removing the last owner returns `ErrLastOwner`, including two concurrent removals.
- [ ] **Step 2: Implement.** PBKDF2-HMAC-SHA-256, 600,000 iterations, 16-byte salt, 32-byte output. Stored text `v1$600000$salt$hash`, sealed with purpose `password` and row = user ID. Unknown logins run the same hash against a dummy. At most 2 hashes run at once. Throttling is in memory, keyed by lower-case login. Update `seen` at most once a minute.
- [ ] **Step 3: Run tests** (expect PASS) **and commit** `feat: local accounts, sessions and roles`.

### Task 4: Web shell, sign-in and workspaces

**Files:** Create `internal/web/{server,middleware,render,account,workspaces}.go`, `templates/{base,login,setup,account,workspaces}.html`, `static/app.css`, `cmd/monitor/main.go`, tests.

**Interfaces (produces):**
```go
type Server struct { Cfg config.Config; DB *store.DB; Auth *auth.Auth; /* later tasks add fields */ }
func (s *Server) Handler() http.Handler
type ctxUser struct { auth.User; Session []byte; Workspace int64; Role auth.Role }
func (s *Server) member(min auth.Role, h func(w http.ResponseWriter, r *http.Request, u ctxUser)) http.Handler // 404 for non-members
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data any)
```

Routes: `GET /healthz`, `GET|POST /login`, `POST /logout`, `GET|POST /setup`, `GET|POST /account`, `POST /account/sessions/revoke`, `GET|POST /admin/workspaces`, `POST /admin/workspaces/{id}/delete`, `GET /` (redirects to the first workspace, or shows "Ask an owner for an invitation"). Workspace pages live under `/w/{ws}/`. The selector is a GET form with a "Switch" button that `app.js` later hides.

- [ ] **Step 1: Write failing tests** in `web_test.go`, with a helper `newApp(t) *app` that signs in users and is reused by all later web tests
  - `TestSetupOnce`: the token creates an admin and first workspace; a second use returns 404.
  - `TestHeaders`: CSP exactly as in Global Constraints, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store` on pages.
  - `TestCookie`: `__Host-session`, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`. On `http://localhost` it is `session` without `Secure`.
  - `TestCrossOriginPost`: a POST with `Sec-Fetch-Site: cross-site` returns 403.
  - `TestTenantIsolation`: a table over every registered `/w/` route; a member of another workspace gets 404. **Later tasks add their routes to this table.** The test fails if a registered route is missing from it.
  - `TestRoleMatrix`: a table of route and minimum role; one role lower gets 403.
- [ ] **Step 2: Implement.** Use `http.ServeMux` patterns and wrap with `http.NewCrossOriginProtection()`. Port the look from `f-combined.html` into `app.css`. The setup link goes to standard output as `Open <MONITOR_URL>/setup?token=... to create the first account`. Limit request bodies to 64 KB. `serve` shuts down cleanly on SIGTERM within 10 s. Deleting a workspace requires typing its name.
- [ ] **Step 3: Run the app and check by eye** at 1360 px and 375 px: setup, sign in, switch workspace, sign out.
- [ ] **Step 4: Run tests** (expect PASS) **and commit** `feat: web shell, sign-in and workspaces`.

---

## Milestone 2: working checks and graphs

### Task 5: Monitor settings

**Files:** Create `internal/monitors/monitors.go`, `internal/web/monitor_form.go`, `templates/monitor_form.html`, tests.

**Interfaces (produces):**
```go
type Header struct { Name, Value string }
type Monitor struct {
    ID, Workspace int64; Name, URL, Method, Expect, Keyword, Domain string
    Every, Timeout, Redirects, Threshold, CertDays int   // seconds, hops, checks, days
    Headers []Header; Channels []int64; Paused bool
}
type FieldErrors map[string]string
func Validate(m *Monitor) FieldErrors
func StatusOK(expect string, code int) bool
type Repo struct { DB *store.DB; Box *secret.Box }
func (r *Repo) Save(ctx context.Context, m *Monitor, keep []string) error  // keep: header names whose stored value stays
func (r *Repo) Get(ctx context.Context, workspace, id int64, withSecrets bool) (Monitor, error)
func (r *Repo) List(ctx context.Context, workspace int64, q string) ([]Monitor, error)
func (r *Repo) Active(ctx context.Context) ([]Monitor, error)              // all workspaces, with secrets
func (r *Repo) Delete(ctx context.Context, workspace, id int64) error      // keeps name, outages, alerts
```

Routes: `GET|POST /w/{ws}/monitors/new`, `GET|POST /w/{ws}/monitors/{id}/edit`, `POST .../delete` (editor).

Defaults and limits: interval 60 s (30-86400); timeout 10 s (1-60, below the interval); expected status `200-299` (comma-separated codes or ranges); redirects 5 (0-10); threshold 3 (1-20); certificate warning 14 days (1-90); up to 20 headers. Methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS. Requests have no body.

- [ ] **Step 1: Write failing tests**
  - `TestValidate`: table including `ftp://x`, `https://user:pw@x`, `http://`, header name with a space, header value with a newline, `Host`, `Content-Length`, `Connection` and `Transfer-Encoding` headers refused, `expect` of `299-200` and `99`.
  - `TestValidateIDN`: `https://müller.example` returns the `url` error "Use the encoded form of this name, starting with xn--."
  - `TestValidateHeadKeyword`: HEAD plus keyword returns "HEAD responses have no body. Use GET to check for text."
  - `TestHeadersEncrypted`: `s3cret-value` is in neither the database file nor the edit page; the header name is on the page.
  - `TestKeepHeader`: saving with an empty value and the name in `keep` retains it; without `keep` it is removed.
  - `TestDeleteKeepsHistory`: outages and alerts remain; headers, recent, trend, certificate and dns rows are gone. An open outage is ended with `by_pause = 1`, so it does not stay "Open" forever.
- [ ] **Step 2: Implement.** Seal header values with purpose `header` and row `monitorID/lowercase name`. On an error, redisplay the form with status 422, the typed values except secrets, and `aria-describedby` errors.
- [ ] **Step 3: Run tests** (expect PASS) **and commit** `feat: monitor settings with encrypted headers`.

### Task 6: The probe

**Files:** Create `internal/check/check.go`, `internal/probe/{policy,resolve,probe}.go`, tests.

**Interfaces (produces):**
```go
// check
type Check struct { At int64; Phases [6]uint16; Code uint16 } // ms: DNS, TCP, TLS, TTFB, Download, Redirects
const Failed uint16 = 0x8000  // flag; low bits are an HTTP status or one of:
const ( CodeDNS uint16 = iota + 1; CodeBlocked; CodeConnect; CodeTLS; CodeTimeout; CodeKeyword; CodeProtocol; CodeRedirect )
func (c Check) OK() bool
func (c Check) Total() int
func Reason(code uint16) string        // "Status 503", "No response in time", "Text not found", ...
// probe
type Policy struct { Allow []netip.Prefix }
func (p Policy) Permit(a netip.Addr) bool
type Cert struct { NotBefore, NotAfter time.Time; Subject, Issuer, Serial, Protocol, Cipher, Error string; SANs []string; Fingerprint [32]byte }
type Result struct { check.Check; Cert *Cert }
type Prober struct { Policy Policy; Lookup func(context.Context, string) ([]netip.Addr, error); Roots *x509.CertPool }
func (p *Prober) Do(ctx context.Context, m monitors.Monitor) Result
```

- [ ] **Step 1: Write failing tests**
  - `TestPermit`: refuses `127.0.0.1`, `::1`, `10.0.0.1`, `172.16.0.1`, `192.168.0.1`, `100.64.0.1`, `169.254.1.1`, `fe80::1`, `fc00::1`, `0.0.0.0`, `224.0.0.1`, `::ffff:10.0.0.1`, `64:ff9b::a00:1`; allows `1.1.1.1`. With `10.0.0.0/8` allowed, `10.0.0.1` passes. `169.254.169.254` and `fd00:ec2::254` are refused even with `0.0.0.0/0` and `::/0` allowed.
  - `TestPhases`: a TLS server waiting 60 ms before the first byte and 40 ms before the last gives TTFB of 55-150 and Download of 35-120, over HTTP/2.
  - `TestUntrustedCert`, `TestExpiredCert`: `CodeTLS`, `Cert` is filled, and the server received 0 requests.
  - `TestTimeout`: a silent server gives `CodeTimeout` within 1.5 times the timeout.
  - `TestFallbackAddress`: addresses `[2001:db8::1 (dial fails), 127.0.0.1]` give a passing check.
  - `TestNoSecondLookup`: `Lookup` is called once and the dialled address is the one returned.
  - `TestMixedAddresses`: one public and one private address gives `CodeBlocked` without dialling.
- [ ] **Step 2: Implement.** Use a new `http.Transport` per check with `DisableKeepAlives`, `ForceAttemptHTTP2` and `Proxy: nil`. TLS uses `InsecureSkipVerify: true` plus `VerifyConnection`, which records the certificate and then verifies the chain (with intermediates), host name and dates, returning an error to stop before the request. This was proven in a spike on 26 December 2026. Dial addresses in order, giving each at most a third of the remaining time while others remain. Unmap IPv4-in-IPv6 before the policy check. Clamp phases to 65535. The User-Agent is `monitor/1` unless a header sets it. Resolver: `net.Resolver{PreferGo: true}`.
- [ ] **Step 3: Run tests with `-race`** (expect PASS) **and commit** `feat: probe with phase timing and network policy`. Assert zero or more, not above zero, for local DNS/TCP times: they round to 0 ms.

### Task 7: Redirects and assertions

**Files:** Create `internal/probe/redirect.go`; modify `probe.go`; tests.

**Interfaces:** completes `Prober.Do`; no new exports.

- [ ] **Step 1: Write failing tests**
  - `TestRedirectTime`: a 50 ms redirecting hop appears in `Phases[5]`; other phases describe the final hop.
  - `TestRedirectDropsHeaders`: custom headers reach the same origin but not another host, port or scheme.
  - `TestRedirectRefused`: HTTPS to HTTP, a redirect to `127.0.0.1` under a default policy, a non-HTTP scheme, and more hops than allowed. Codes: `CodeRedirect`, except `CodeBlocked` for the address.
  - `TestRedirectsOff`: with 0 hops, a 302 is judged against `Expect`.
  - `TestRedirectMethod`: POST becomes GET after 301, 302 and 303, and stays POST after 307 and 308.
  - `TestKeyword`: matches in plain and gzip bodies; no match gives `CodeKeyword`; text after 2 MiB is not found, and reading stops there.
  - `TestStatus`: 503 with `200-299` gives `Failed|503`; a wrong status wins over a missing keyword.
- [ ] **Step 2: Implement** a loop that calls `RoundTrip` per hop, so every hop passes resolve and policy. Leave `Accept-Encoding` unset so Go decompresses; apply the limit after decompression. Keyword match is case-sensitive.
- [ ] **Step 3: Run tests** (expect PASS) **and commit** `feat: safe redirects and assertions`.

### Task 8: Compact storage and trends

**Files:** Modify `internal/check/check.go`; create `internal/engine/trend.go`; tests.

**Interfaces (produces):**
```go
// check
func (c Check) Append(b []byte) []byte            // 16 bytes: uint16 LE second-in-hour, six phases, code
func Decode(hour int64, b []byte) []Check         // hour = Unix hours
func P95(cs []Check) ([6]uint16, bool)            // nearest rank by Total over passing checks; false if none
// engine
type Bucket struct { Start, End int64; N, Failed int; P95 *[6]uint16 }
type Range struct { Name string; Span, Step int64; Tier int }  // 24h/15m tier 0, 7d/2h tier 1, 30d/6h tier 2, 90d/24h tier 3
var Ranges [4]Range
type Trends struct { DB *store.DB }
func (t *Trends) Append(ctx context.Context, tx *sql.Tx, monitor int64, c check.Check) error
func (t *Trends) Last(ctx context.Context, monitor int64, n int) ([]check.Check, error)
func (t *Trends) Buckets(ctx context.Context, monitor int64, r Range, now int64) ([]Bucket, error)
func (t *Trends) Roll(ctx context.Context, now int64) error    // save finished periods, then delete expired rows
```

- [ ] **Step 1: Write failing tests**
  - `TestPackRoundTrip`: 16 bytes, all fields intact, including code `Failed|503`.
  - `TestP95`: totals 1 to 100 return the check with total 95; its phases sum to 95; failed checks are ignored; one check returns itself.
  - `TestRollBeforeExpiry`: checks from 3 days ago with no later `Roll` (app was off) still produce tier 1, 2 and 3 rows, then the raw rows are deleted.
  - `TestGapIsNotOutage`: hours without checks give buckets with `N == 0`, and no outage row.
  - `TestRollTwice`: running twice changes nothing.
  - `TestUnfinishedBucket`: today's bucket in the 90-day range is computed from raw checks.
  - `TestRetention`: raw 25 h; tiers 7, 30 and 90 days; outages without `opened` 90 days; opened outages and alerts are never deleted.
  - `TestStorageBudget`: 100 monitors at 60 s for 25 h plus full tiers is under 5 MB after `incremental_vacuum` and checkpoint. Skipped with `-short`.
- [ ] **Step 2: Implement.** Bucket starts are multiples of the step in UTC. `Roll` runs at start-up and every 15 minutes, in one transaction per monitor, followed by `PRAGMA incremental_vacuum`.
- [ ] **Step 3: Run tests** (expect PASS) **and commit** `feat: packed checks and trends`.

### Task 9: Outages and scheduling

**Files:** Create `internal/engine/{record,scheduler}.go`, tests; modify `main.go`.

**Interfaces (produces):**
```go
type Engine struct { DB *store.DB; Repo *monitors.Repo; Trends *Trends; Probe func(context.Context, monitors.Monitor) probe.Result; Now func() time.Time; Wake func() }
func (e *Engine) Record(ctx context.Context, m monitors.Monitor, r probe.Result) error  // one transaction
func (e *Engine) Run(ctx context.Context) error
func (e *Engine) CheckNow(id int64)
func (e *Engine) Reload(id int64)                                   // after create, edit, pause, resume, delete
func (e *Engine) Pause(ctx context.Context, workspace, id int64, on bool) error
type State int // Up, Failing, Down, Paused, Pending (no check yet)
func (e *Engine) State(ctx context.Context, monitor int64) (State, *Outage, error)
type Outage struct { ID, Monitor, Started, Ended, Opened int64; Fails int; Code uint16; ByPause bool }
```

- [ ] **Step 1: Write failing tests**
  - `TestThreshold`: with threshold 3, failures 1 and 2 leave `opened` NULL and create no alerts; failure 3 sets `opened` and adds one down alert per channel; failure 4 adds none.
  - `TestRecovery`: the next success sets `ended` and adds one recovery alert per channel; an outage that never opened adds none.
  - `TestAtomic`: an error injected before commit leaves no check, outage or alert.
  - `TestRestartDuringOutage`: a new `Engine` on the same file continues the count and does not open a second incident.
  - `TestPauseDuringOutage`: pausing ends the outage with `by_pause = 1` and no recovery alert; a pending down alert is still sent.
  - `TestEditDuringOutage`: changing URL, method, headers or assertions ends it the same way; changing only the name does not.
  - `TestResultAfterDelete`: a result for a monitor deleted, paused or edited mid-check is discarded.
  - `TestNoOverlap`: a slow monitor never runs twice at once, including through `CheckNow`.
  - `TestStartup`: each active monitor is checked once within its first interval, spread by stable jitter from its ID.
- [ ] **Step 2: Implement** with a heap of due times, 32 workers and one goroutine owning the heap. `Record` compares a per-monitor in-memory revision, raised by `Reload`, to discard stale results. On shutdown, cancelled checks are not recorded.
- [ ] **Step 3: Run tests with `-race`** (expect PASS) **and commit** `feat: scheduler and durable outages`.

### Task 10: Monitor page

**Files:** Create `internal/web/{chart,monitor_page}.go`, `templates/monitors.html`, tests; extend `app.css`.

**Interfaces (produces):**
```go
func heartbeat(cs []check.Check, paused bool, tz *time.Location) template.HTML            // 30 beats
func trendChart(bs []engine.Bucket, outs []engine.Outage, r engine.Range, now int64, tz *time.Location) template.HTML
type Summary struct { Availability string; Downtime time.Duration; Outages, HighestP95 int }
func summarize(bs []engine.Bucket, outs []engine.Outage, from, to int64) Summary
```

Routes: `GET /w/{ws}/monitors`, `GET /w/{ws}/monitors/{id}?r=24h|7d|30d|90d&q=`, `POST .../check`, `.../pause`, `.../resume`.

- [ ] **Step 1: Write failing tests**
  - `TestHeartbeatEqual`: every beat has the same height and width; classes are `ok`, `no` or `off`; fewer than 30 checks are padded on the left with `off`.
  - `TestChartOutage`: a full-height `rect.out`; width matches its duration and is at least 3; an ongoing outage reaches the right edge; the line breaks in a bucket without passing checks.
  - `TestChartLayers`: for a bucket, the top of the last layer equals the line's y. Order is DNS, TCP, TLS, TTFB, Download, then grey Redirects, whose legend entry appears only when some value is non-zero.
  - `TestChartEmpty`: shows "No checks ran in the last 24 hours."
  - `TestSummarize`: 12 minutes down in 24 h gives `99.167%`; downtime is clipped to the range; no checks gives `–`.
  - `TestListOrder`: down, failing, certificate warning, up, paused; then by name.
  - `TestChartEscapes`: a monitor named `<script>` is escaped everywhere.
- [ ] **Step 2: Implement** from `f-combined.html` (`trend`, `beat`, `key`, layout), using classes instead of `style`. No caption above the monitor list. New monitors show "Waiting for the first check". An empty workspace shows "No monitors yet" and an "Add monitor" button.
- [ ] **Step 3: Compare with the mockup in a browser** at 1360 px and 375 px, against local test servers for passing, failing, slow and redirecting pages.
- [ ] **Step 4: Run tests** (expect PASS) **and commit** `feat: monitor page with heartbeats and graph`.

---

## Milestone 3: alerts

### Task 11: Channels and delivery

**Files:** Create `internal/alert/{outbox,slack,telegram,message}.go`, `internal/web/channels.go`, `templates/channels.html`, tests.

**Interfaces (produces):**
```go
type Channel struct { ID, Workspace int64; Kind int; Name string; Slack struct{ URL string }; Telegram struct{ Token, Chat string } }
type Outcome struct { OK, Permanent bool; Code int; Error string; RetryAfter time.Duration }
type Outbox struct { DB *store.DB; Box *secret.Box; BaseURL string; Client *http.Client; Now func() time.Time; SlackHost, TelegramBase string }
func (o *Outbox) Run(ctx context.Context) error
func (o *Outbox) Wake()
func (o *Outbox) Test(ctx context.Context, c Channel) Outcome       // sent at once, not logged
func backoff(attempt int) time.Duration                             // 30 s doubling, at most 1 h
```

Routes: `GET /w/{ws}/channels`, `GET|POST .../channels/new`, `GET|POST .../channels/{id}/edit`, `POST .../channels/{id}/test`, `POST .../channels/{id}/delete` (editor).

- [ ] **Step 1: Write failing tests**
  - `TestBackoff`: 30 s, 1 min, 2 min, ... 1 h, 1 h. Delivery stops 24 h after `created` with the error "Gave up after 24 hours".
  - `TestRetryAfter`: Slack's header and Telegram's `parameters.retry_after` both override a shorter backoff.
  - `TestPermanent`: 400, 401, 403, 404 and 410 stop at once; 429, 5xx and network errors retry.
  - `TestSurvivesRestart`: a pending alert is sent by a new `Outbox` on the same file.
  - `TestOrder`: a recovery alert waits until the same outage's down alert on that channel is done; other channels are not held up.
  - `TestNoTokenInErrors`: a failing Telegram call stores no token in `error` or the log (Go's URL errors include the full URL).
  - `TestSlackURL`: only `https://hooks.slack.com/` is accepted.
  - `TestMessages`: exact text for all three kinds, for example `Checkout API is down: Status 503. Since 14:20 UTC.` plus a link; Slack and Telegram special characters in names are escaped.
  - `TestDeleteChannel`: `config` becomes NULL, the name remains, pending alerts end with "Channel deleted".
- [ ] **Step 2: Implement.** The outbox claims due rows, sends without holding a transaction, then saves. Four senders, 10 s timeout, no redirects. Uses the environment proxy. Seal config as JSON with purpose `channel` and row = channel ID.
- [ ] **Step 3: Run tests with `-race`** (expect PASS) **and commit** `feat: Slack and Telegram alerts with retry`.

### Task 12: Incidents and alerts list

**Files:** Create `internal/web/incidents.go`, `templates/events.html`, tests; modify the monitor page.

**Interfaces (produces):**
```go
type AlertRow struct { At int64; Kind int; Channel string; Attempts int; Done, NextAt int64; Code int; Error string }
type Event struct { Monitor int64; MonitorName string; Outage *engine.Outage; CertEnd, At int64; Alerts []AlertRow }
func (s *Server) events(ctx context.Context, workspace, monitor int64, before string, limit int) (evs []Event, next string, err error) // monitor 0 = all
```

Route: `GET /w/{ws}/incidents?before=`.

- [ ] **Step 1: Write failing tests**
  - `TestEventsGrouped`: alerts appear under their outage in order; certificate warnings with one fingerprint form one event; failures below the threshold are not listed.
  - `TestEventsPaging`: 120 events in pages of 50 with no repeats or gaps, including equal timestamps.
  - `TestEventStates`: "Open, 12 min", "Recovered in 6 min", "Ended when paused", "Delivered", "Retrying at 14:34", and the error for a stopped alert.
  - `TestDeletedMonitorStays`: its events are listed without a link.
- [ ] **Step 2: Implement** with a template shared by both pages. The cursor is `time.kind.id`. The monitor page shows 20 events and a "Show older" link.
- [ ] **Step 3: Run tests** (expect PASS) **and commit** `feat: incidents and alerts in one list`.

---

## Milestone 4: certificate, DNS and domain

### Task 13: Certificates and expiry warnings

**Files:** Create `internal/enrich/cert.go`, `templates/validity.html`, tests; modify `record.go` and the monitor page.

**Interfaces (produces):** `func SaveCert(tx *sql.Tx, m monitors.Monitor, c *probe.Cert, now int64) error`, called inside `Engine.Record`.

- [ ] **Step 1: Write failing tests**
  - `TestExpiryOnce`: at 14 days left, one alert per channel; 100 more checks add none; a new fingerprint inside the window adds one more; a channel added later gets its own.
  - `TestExpiryWindow`: nothing at 14 days and 1 minute.
  - `TestCertKeptOnFailure`: a connection failure keeps the last certificate; an expired one is saved with its error.
  - `TestSwitchToHTTP`: the row is removed and the page says "None, this monitor uses HTTP".
  - `TestCertPanel`: closed row reads "Valid until 25 Feb 2027 (61 days left)"; the open section has issuer, subject, names, validity, serial, protocol, cipher and SHA-256 fingerprint; text from the certificate is escaped.
- [ ] **Step 2: Implement.** Write the row only when the fingerprint or error changes, or once a day. Warnings use `INSERT OR IGNORE` against `alerts_cert`.
- [ ] **Step 3: Run tests** (expect PASS) **and commit** `feat: certificate details and expiry warnings`.

### Task 14: DNS and domain registration

**Files:** Create `internal/enrich/{dns,rdap}.go`, tests; extend `validity.html`; modify `main.go`.

**Interfaces (produces):**
```go
type Enricher struct { DB *store.DB; Client *http.Client; BootstrapURL string; Resolver *net.Resolver; Now func() time.Time }
func (e *Enricher) Run(ctx context.Context) error
func (e *Enricher) DNS(ctx context.Context, m monitors.Monitor) error
func (e *Enricher) RDAP(ctx context.Context, host string) (domain string, err error)
```

- [ ] **Step 1: Write failing tests** with a fake UDP DNS server and a fake RDAP server
  - `TestDNSChanged`: the same answers in another order leave `changed` alone; a new address updates it.
  - `TestDNSFailure`: keeps the last answer and records the error.
  - `TestRDAPParents`: `a.b.example.co.uk` asks for names from longest to shortest until one is found; the bare TLD is never asked.
  - `TestRDAPUnsupported`: `.de` shows "Registry does not publish RDAP" and sends no request.
  - `TestRDAPCache`: two monitors on one domain cause one request in 24 h; errors retry after 1, 2, 4 ... 24 h.
  - `TestRDAPParse`: registrar, three dates, statuses and nameservers, including missing fields and a missing registrar.
  - `TestRDAPUntrusted`: responses over 1 MiB, redirects to a private address and non-HTTPS servers are refused.
  - `TestIPHost`: a monitor on an IP address shows "Not applicable" for both.
- [ ] **Step 2: Implement.** DNS runs hourly per monitor, asking for A, AAAA, CNAME, NS, MX and TXT, and capturing the resolver address through `Resolver.Dial`. Bootstrap: `https://data.iana.org/rdap/dns.json`, reduced to TLD and server, kept 7 days in `meta`; an old copy is used if refresh fails. At most 2 RDAP requests at once.
- [ ] **Step 3: Run tests** (expect PASS) **and commit** `feat: DNS and RDAP details`.

---

## Milestone 5: people

### Task 15: Members and invitations

**Files:** Create `internal/auth/invite.go`, `internal/web/{members,invite}.go`, `templates/{members,invite}.html`, tests.

**Interfaces (produces):**
```go
type Invitation struct { Workspace int64; WorkspaceName string; Role Role; Email string; Expires int64 }
func (a *Auth) Invite(ctx context.Context, workspace int64, r Role, email string) (token string, err error)
func (a *Auth) PeekInvite(ctx context.Context, token string) (Invitation, error)
func (a *Auth) AcceptInvite(tx *sql.Tx, token string, userID int64, verifiedEmail string) error
var ErrInvite error  // unknown, used, expired or for another address: one message for all
```

Routes: `GET|POST /w/{ws}/members`, `POST .../members/{user}/role`, `POST .../invitations/revoke` (owner); `GET|POST /invite/{token}`.

- [ ] **Step 1: Write failing tests**
  - `TestInviteOnce`: 20 concurrent accepts by different users give exactly one membership.
  - `TestInviteExpiry`: valid at 71 h 59 min, invalid at 72 h.
  - `TestInviteEmailBound`: works only when the verified address matches, ignoring case. A new local account cannot use a bound invitation, because nothing has verified its address.
  - `TestInviteGetIsSafe`: opening the link does not consume it.
  - `TestInviteNeverLowersRole`: an owner accepting a viewer invitation stays owner, and the invitation is consumed.
  - `TestInviteTokenHidden`: the link is shown once, right after creation, and is not in the database.
- [ ] **Step 2: Implement.** Consume with `DELETE ... WHERE hash = ? AND expires > ? RETURNING`. The invitation page offers: accept as the signed-in user, sign in, create a local account, and OIDC when configured. The email field is offered only when OIDC is on. Add `Referrer-Policy: no-referrer` to this page.
- [ ] **Step 3: Run tests** (expect PASS) **and commit** `feat: members and single-use invitations`.

### Task 16: OIDC

**Files:** Create `internal/auth/{oidc,jwt}.go`, `internal/web/oidc.go`, tests.

**Interfaces (produces):**
```go
type Claims struct { Issuer, Subject, Email, Name, Nonce, AZP string; EmailVerified bool; Audience, Groups []string; Expiry, IssuedAt int64 }
type Provider struct { /* config, client, cached discovery and keys */ }
func NewProvider(c config.OIDC, redirectURL string, client *http.Client, now func() time.Time) *Provider
func (p *Provider) AuthURL(ctx context.Context, state, nonce, verifier string) (string, error)
func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string) (Claims, error)
func (p *Provider) Allowed(c Claims) bool
```

Routes: `POST /oidc/start`, `GET /oidc/callback`.

- [ ] **Step 1: Write failing tests** against a fake provider in `oidc_test.go`
  - `TestTokenRejected`: `alg` of `none` and `HS256` (signed with the public key); wrong signature, issuer, audience or nonce; several audiences without a matching `azp`; expired; issued in the future; RSA key under 2048 bytes; key type not matching `alg`; unknown critical header. Allow 60 s of clock difference.
  - `TestAlgorithms`: RS256, PS256 and ES256 pass.
  - `TestKeyRotation`: an unknown `kid` causes one refetch, at most once a minute.
  - `TestPKCE`: `S256`, and the challenge matches the verifier sent at exchange.
  - `TestState`: missing, reused, expired (10 min) or from another browser returns 400 with a "Start again" link.
  - `TestDiscoveryIssuer`: a different issuer in the document is refused, as are non-HTTPS endpoints (loopback allowed in tests only).
  - `TestAllowlists`: no lists allow everyone; several lists allow a match in any one; email and domain need `email_verified`; `evil-example.com` does not match `example.com`.
  - `TestNoEmailLinking`: a new subject with an existing user's email creates a separate user.
  - `TestInviteThroughOIDC`: starting from an invitation returns and accepts it.
  - `TestNoWorkspace`: a valid sign-in without membership shows "Ask an owner for an invitation".
- [ ] **Step 2: Implement.** Store the state's hash in `oidc_flows` and the state in a `__Host-oidc` cookie, `SameSite=Lax`, 10 minutes. Delete the row on first use. Load discovery on first use, so an unreachable provider does not stop the app or local sign-in. Scopes: `openid email profile`. Limit responses to 1 MiB. Check allowlists at every sign-in.
- [ ] **Step 3: Run tests** (expect PASS) **and commit** `feat: OIDC sign-in`.

---

## Milestone 6: ready to run

### Task 17: JavaScript, keyboard and accessibility

**Files:** Create `internal/web/static/app.js`; modify templates and `app.css`; tests.

**Interfaces:** elements with `data-live="name"` are refreshed; links with `data-dialog` open in a dialog.

- [ ] **Step 1: Write failing tests**
  - `TestAppJSSize`: under 3072 bytes.
  - `TestStaticCaching`: asset URLs contain a content hash and are cached for a year.
  - `TestLabels`: every input on every page has a label, every page has one `h1`, and every SVG has a text alternative.
- [ ] **Step 2: Implement.** Every 15 s, while the page is visible and no dialog is open, fetch the current URL and replace changed `data-live` regions. Keep open `<details>`, scroll position and focus. Stop and go to sign-in if the response redirects there. After a failed refresh, the status bar says "Not updated since 14:32". Submit the workspace selector on change. Arrow keys move through the monitor list when it has focus.
- [ ] **Step 3: Check in a browser** at 1360 px and 375 px: JavaScript off, keyboard only, 200% zoom, a dialog with a validation error, and a refresh while a section is open. Text contrast is at least 4.5:1.
- [ ] **Step 4: Run tests** (expect PASS) **and commit** `feat: live refresh, dialogs and keyboard support`.

### Task 18: Commands, image and documentation

**Files:** Create `Dockerfile`, `.dockerignore`, `compose.yaml`, `README.md`; modify `cmd/monitor/main.go`; tests.

**Interfaces (produces):** commands `serve` (default), `healthcheck` (exit 0 or 1), `backup <file>`, `rotate-key` (reads the new key from `MONITOR_NEW_KEY_FILE`; the app must be stopped).

- [ ] **Step 1: Write failing tests**
  - `TestBackup`: a copy made while checks are being written opens and passes `PRAGMA integrity_check`; an existing target is refused.
  - `TestRotateKey`: all header, channel and password values open with the new key only; an error halfway leaves the old key working.
  - `TestSecondProcess`: starting against a database in use fails with a clear message. Use an exclusive lock on `monitor.db.lock`.
  - `TestEndToEnd`: setup, add a monitor on a local server, break it, see one incident and one fake Slack message, restart the app, fix it, see one recovery.
- [ ] **Step 2: Implement the commands.** Backup uses `VACUUM INTO`.
- [ ] **Step 3: Write the Dockerfile.** Build stage: a pinned `golang:1.27-alpine` digest with `gcc` and `musl-dev`; `CGO_ENABLED=1 go build -mod=vendor -trimpath -tags "sqlite_omit_load_extension netgo osusergo" -ldflags "-s -w -linkmode external -extldflags -static"`, with `time/tzdata` embedded. Final stage: `scratch`, CA certificates, an empty `/data` owned by 65532, `USER 65532:65532`, `VOLUME /data`, `HEALTHCHECK CMD ["/monitor","healthcheck"]`. Compose adds `read_only: true`, `cap_drop: [ALL]` and `no-new-privileges`.
- [ ] **Step 4: Verify the image on a machine with Docker.** `docker build --network=none .` passes once the build stage's packages are cached; the image is at most 15 MB; `docker inspect` reports healthy; data survives `docker restart`.
- [ ] **Step 5: Write the README:** quick start, making a key, all variables, reverse proxy, OIDC, backup and key rotation, and what losing the key means.
- [ ] **Step 6: Run** `go vet ./... && go test -race ./...` (expect PASS) **and commit** `feat: image, commands and documentation`.
