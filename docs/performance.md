# Performance review

Measured on Linux amd64 under WSL with an i7-12700, Go 1.27.5, Alpine, CGO and vendored SQLite. Page times are medians of three 250 ms runs with a signed-in user, Europe/Prague time, gzip and a local database. In the page tests each monitor had a day of checks at one-minute intervals. These are short, synthetic runs. The baseline already included request bodies and chart changes.

## Results by phase

| Phase | Measurement | Before | After |
| --- | --- | ---: | ---: |
| 1. Cache time zones and read statements, remove redundant reads | Workspaces | 185 µs | 101 µs |
| | Account | 239 µs | 169 µs |
| | Empty incidents page | 633 µs | 364 µs |
| 2. Split the Docker build and share build tags with CI | Go compilation, original cold build vs CSS rebuild | 32.5 s monolithic | 1.3 s with dependencies cached |
| 3. Batch heartbeats and alert deliveries | 50 monitors | 3.375 ms | 3.328 ms |
| | 50 incidents with deliveries | 1.313 ms | 1.225 ms |
| | One visible monitor out of 50 | 1.855 ms | 1.956 ms |
| 4. Skip saved periods and avoid repeated reads | Maintenance with all completed periods saved | 12.487 ms | 1.602 ms |
| | Record one successful HTTPS result | 184 µs | 127 µs |
| 5. Check configuration revisions, load secrets once | Record result with a token and a 4 KiB request body | 127 µs | 54 µs |
| 6. Switch monitors using HTML fragments | Full page vs detail in a workspace of 50 | 3.380 ms | 1.699 ms |
| 7. Evaluate profile-guided optimization | Mixed workload, 50 monitors per iteration | 91.950 ms | 88.969 ms |

The build split moves 31.4 seconds into a reusable layer. Cold compilation still took about 33 seconds. Only the local build steps were measured. The final runtime image was 16.4 MB.

Batching cut the 50-monitor heartbeat reads from 51 to one or two queries and the incident list with deliveries from 51 to two. The initial filtered case slowed by 0.10 ms. The final filtered median was 1.796 ms, down from 2.385 ms before phase 1. The clearest saving was in maintenance, where allocated bytes per tick fell from 24.3 MB to 0.206 MB. A tick that creates new rollups still has to read and group the checks.

## Final checks and limits

At the end of the seven phases, the full dashboard took 3.315 ms, a switch took 1.595 ms and recording a result took 55 µs. A refresh with identical output took 2.680 ms and returned 204 with no body. A refresh with a moving chart took 3.011 ms. At that point the server still rendered every section before comparing it. Regular links and forms work with JavaScript disabled.

The browser's request duration includes the network and proxy. Compare it with the authenticated response's `Server-Timing` entry named `app` before attributing a 45 ms request to Go. The local timings exclude network transit, the proxy and painting. No production latency was measured.

PGO stays off. The final median dropped by 3.2% across five interleaved pairs. An earlier run gained 1.5% with overlapping timings. The test binary grew from 18.92 MB to 19.09 MB. Training includes both the app and the simulated HTTPS server in one process. A production profile and an independent workload would give stronger evidence before shipping a profile. No profile is bundled.

## Follow-up review of automatic refreshes

The server now compares the data behind each section before running its template. The chart and heartbeat SVGs are drawn on demand. A heartbeat uses only the timestamp and status of each check. Encoding all six phase timings for every heartbeat made the first prototype slower on a busy dashboard, so the version calculation skips them.

These are separate, paired measurements on Windows amd64 with Go 1.27.5 and the same i7-12700. Both test binaries used the same fixtures, build tags and gzip settings. The table shows medians of six 500 ms runs per binary, alternating which binary ran first. Compare columns within this table independently of the earlier Linux measurements.

| Signed-in request | Before | After | Time saved | Allocated bytes per request |
| --- | ---: | ---: | ---: | ---: |
| 50 monitors, unchanged inputs | 3.658 ms | 1.141 ms | 69% | 1.79 → 0.64 MB |
| Chart advances by 15 seconds | 3.804 ms | 1.996 ms | 48% | 2.78 → 1.60 MB |
| Chart advances and 12 heartbeats change | 3.555 ms | 3.054 ms | 14% | 2.87 → 2.59 MB |
| 50 incidents, unchanged | 0.943 ms | 0.484 ms | 49% | 0.25 → 0.10 MB |
| Full dashboard | 3.625 ms | 3.033 ms | 16% | 2.77 → 2.60 MB |
| Switch monitors | 2.122 ms | 1.840 ms | 13% | 1.30 → 1.31 MB |

The unchanged case holds the clock fixed. The moving-chart case better represents a populated dashboard between checks. The busy fixture alternates two heartbeat snapshots and excludes the database writes used to set them up. The full sidebar still renders if one heartbeat changes. The small increase in bytes per switch was about 1%. All requests still run authorization and database reads.

To repeat the handler benchmark on a checkout, run the following command using the build tags below.

```sh
go test ./internal/web -run '^$' -bench 'Pages/(unchanged|updated|busy|incidentsLive|fifty|switch)$' -benchmem -benchtime=500ms -count=6
```

## Reproduce

Run from the repository root in a disposable Linux environment with a C compiler and Go. The mixed benchmark runs a local HTTPS target, loads encrypted settings, records both passing and failing checks, rolls up history every 15 iterations and serves four compressed pages per iteration. Train on 20 monitors and measure on 50.

```sh
export GOFLAGS="-mod=vendor -tags=$(cat build.tags)"
export CGO_CFLAGS="-O2 -fstack-protector-strong"
go test ./internal/web -run '^$' -bench 'Pages|Record' -benchmem -count=3 -benchtime=250ms
out=$(mktemp -d)
go test -c -pgo=off -o "$out/plain" ./internal/web
"$out/plain" -test.run='^$' -test.bench=Mixed/20 -test.benchtime=6s -test.cpuprofile="$out/mixed.cpu"
go test -c -pgo="$out/mixed.cpu" -o "$out/pgo" ./internal/web
for binary in plain pgo pgo plain plain pgo pgo plain plain pgo
do
  echo "$binary"
  "$out/$binary" -test.run='^$' -test.bench=Mixed/50 -test.benchmem -test.benchtime=20x
done
```

## Fuzzing

Go runs the seed cases during ordinary tests. Weekly CI gives each target 15 seconds of generated input. The history test compares batched reads against full decoding, including sparse hours, truncated records and unrequested monitors. The other targets cover web requests, probe responses and registry documents.

The Linux probe run found a redirect to port 99999 that reached the test dialer. Redirects now use the same port check as the monitor form. The minimized response is a seed, and a regression test checks that ports 0 and 99999 produce “Redirect refused” before dialing.

```sh
for target in engine/History web/Requests probe/Response enrich/Registry
do
  go test -tags "$(cat build.tags)" -run '^$' -fuzz "^Fuzz${target#*/}$" -parallel 3 -fuzztime=25s "./internal/${target%/*}"
done
```
