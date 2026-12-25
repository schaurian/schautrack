# Load testing

A reproducible load harness for Schautrack, what it found, and what one
replica can carry. The harness lives in [`scripts/loadtest/`](../scripts/loadtest/).
It is not part of CI: it builds the app, runs Postgres and up to two replicas
and drives them at full tilt, which would starve the shared self-hosted runners.
Run it on a machine you can spare for a few minutes.

## Running it

Needs Docker with Compose and about 8 free CPU threads. Nothing is installed on
the host: k6 runs as `grafana/k6`, the seeder and SSE driver as `golang`.

```bash
scripts/loadtest/run.sh up 2                 # build this checkout, start db + 2 replicas, seed
RATE=100 scripts/loadtest/run.sh dashboard   # 100 dashboard loads/s for 60 s
RATE=200 scripts/loadtest/run.sh v1          # 200 API-token requests/s
RATE=10  scripts/loadtest/run.sh login       # 10 password logins/s
STREAMS=2000 WRITES=40 scripts/loadtest/run.sh sse
scripts/loadtest/run.sh profile 20 app1      # CPU profile while a scenario runs
scripts/loadtest/run.sh down
```

`up 1` runs one replica. `APP_IMAGE=<tag> run.sh up 2` runs a prebuilt image
instead of building, which is how a before/after comparison runs one harness
against two builds. `DURATION` (default `60s`), `USERS` (default 2000) and, for
`sse`, `RAMP` tune a run.

### The stack (`scripts/loadtest/compose.yml`)

- **Postgres 18** with `max_connections=100`, like the production CloudNativePG
  cluster, on a tmpfs, pinned to `DB_CPUSET` (default `4-7`).
- **app1 / app2**, the app built from the checkout, each limited to
  `APP_CPUS` (default 1) and `APP_MEM` (default `512m`) and pinned to a core of
  its own (`APP1_CPUSET`, `APP2_CPUSET`). Load generators are pinned to
  `GEN_CPUSET` (default `8-11`). Override the sets on a smaller machine.
- Rate limits raised by environment (every request comes from one IP),
  `CAPTCHA_BYPASS=true`, and `PPROF_ADDR=127.0.0.1:6060` (loopback inside the
  container; `run.sh profile` fetches it with `docker exec`).
- Host ports `127.0.0.1:3191`, `3192` (apps) and `55442` (db), all
  overridable (`APP1_PORT`, `APP2_PORT`, `DB_PORT`).

### Seed (`loadtool seed`)

2,000 users `load-<n>@example.org`, each with a session written straight into
the session store (`loadtest-sid-<n>`, CSRF token `loadtest-csrf`), an API
token (`stk_loadtest<n, 35 digits>`), 30 days of history (3 entries and a
weight a day) and an accepted, fully shared link to the other three users of
its group of four. The password hash is made with the app's own argon2id
parameters, so a login costs what a real one does. **The credentials are fixed
and public: never point the harness at a real database.**

### Scenarios

| Scenario | Driver | One iteration |
|---|---|---|
| `dashboard` | k6, constant arrival rate | What the SPA loads for the dashboard: `GET /api/me`, then `/api/dashboard`, `/entries/day`, `/api/todos/day`, `/api/notes/day` in parallel; one time in three a `POST /entries` |
| `v1` | k6 | One `/api/v1` request with a bearer token: entries 35 %, days 20 %, me 15 %, weight 10 %, `POST /entries` (with `Idempotency-Key`) 20 % |
| `login` | k6 | `GET /api/csrf`, then `POST /api/auth/login` (a full argon2id verification) |
| `sse` | `loadtool sse` | Opens `STREAMS` `/events/entries` streams over `RAMP`, spread over the replicas, then writes `WRITES` entries a second, each through the replica that does *not* hold the writer's stream, so every event crosses instances through `NOTIFY`. Reports write latency, event delivery latency (from the event's `at` to arrival), and events received against expected |

Arrival-rate executors keep the offered load fixed: a slow server shows up as
latency and `dropped` iterations, not as a quietly lower request rate.

### Output

Each run writes `scripts/loadtest/results/<stamp>-<scenario>-r<replicas>/`
(gitignored): k6's `summary.json` (or `sse.json`), `stats.csv` (container CPU
and memory every 2 s), `pool.csv` (each replica's `/api/health` pool gauges),
and prints p50/p95/p99 per request name, the error rate, peak CPU and memory,
pool saturation, and **CPU time per request** for each container, read from its
cgroup's `cpu.stat`.

CPU time per request is the number to plan with. Latency depends on everything
else the machine is doing; CPU-seconds per request do not, and the capacity
figures below are derived from them.

## Findings and fixes

Measured on 2026-12-25 on a 12-thread workstation (one app CPU per replica,
Postgres pinned to 4 threads). The before/after pairs below ran back to back on
the same harness while other jobs were loading the machine heavily (load
average 60 to 100), so their latencies are pessimistic and noisy; read the CPU,
memory, transaction and failure figures, which the noise does not move. The
pool and capacity runs were repeated later on a quiet machine (load average
5 to 15).

### 1. A login burst OOM-killed the app (fixed)

argon2id with the app's parameters allocates **64 MiB per password check**, and
nothing bounded how many ran at once. Concurrent logins piled up, each holding
its 64 MiB while they shared the CPU.

| Logins/s, 512 MiB replicas | Before | After |
|---|---|---|
| 20/s over 2 replicas | both replicas **OOM-killed** (exit 137), 85 % of requests failed | no OOM, 0 % failed, peak memory 206 MiB |
| 15/s on 1 replica | **OOM-killed**, 89 % failed | no OOM, 0 % failed, peak 203 MiB, queued (p50 3.3 s): 15/s is above one CPU's capacity |

Fix: every argon2id hash and verification (password checks, the timing
equalisation burns, new hashes, backup codes) takes a slot from one semaphore
(`service.WithPasswordHashSlot`), sized by `PASSWORD_HASH_CONCURRENCY`, default
`GOMAXPROCS` (which follows the container's CPU limit). CPU was the limit on
throughput anyway, so queueing costs no throughput; it turns "OOM and lose
every request on the pod" into "logins wait their turn". Peak login memory is
now about slots x 64 MiB above the base. Test:
`TestPasswordHashingIsBoundedBySlots`.

Sizing rule: with one slot a login burst peaked at 135 to 205 MiB; allow about
`128 MiB + PASSWORD_HASH_CONCURRENCY x 128 MiB` (64 MiB plus Go's GC headroom
per slot), so 256 MiB for a 1-CPU replica. The chart sets no limits by default.

### 2. One `NOTIFY` per recipient (fixed)

An entry write by a user in a linked group published one `pg_notify` per
recipient, each its own transaction, synchronously in the request. Postgres
serialises `NOTIFY` commits on a single lock: under write load
`pg_stat_activity` showed `pg_notify` sessions waiting on `Lock:object`.

Now one broadcast is one notification whose envelope lists every recipient.
Same harness, 2 replicas, 1,000 streams, 150 writes/s for 30 s, groups of 4:

| | Before | After |
|---|---|---|
| DB transactions committed | 37,060 (8.2 per write) | 23,475 (5.2 per write) |
| DB CPU | 12.3 s | 10.6 s (-14 %) |
| App CPU (both replicas) | 10.6 s | 9.6 s (-9 %) |
| Write latency p50 / p95 / p99 | 11 / 28 / 54 ms | 8 / 22 / 39 ms |
| Event delivery p50 / p95 / p99 | 4 / 12 / 22 ms | 3 / 9 / 18 ms |
| Events delivered | 8,912 of 8,912 | 8,928 of 8,928 |

The envelope's `u` still names the source, so during a rolling update a replica
on the old version delivers the event to the source's own streams (only the
friends' refresh waits for their next reconnect). Tests:
`TestActivityBroadcastIsOneNotifyForTheWholeGroup`,
`TestGroupEnvelopeNamesTheSourceForOlderInstances`.

### 3. The pool size was fixed at 20 (now configurable)

`MaxConns = 20` was hard-coded. Each replica also holds one connection outside
the pool for `LISTEN`, so a deployment needs up to `replicas x 21`
connections, and one more replica's worth during a rolling update. With the
CloudNativePG default of `max_connections = 100` (3 reserved for superusers)
four replicas fit (84 connections), but a rolling update's extra pod takes it
to 105: **three replicas** is the safe maximum.

`DB_POOL_MAX_CONNS` (chart: `config.dbPoolMaxConns`) now sets it. What a
smaller pool costs, dashboard scenario at 120 loads/s (640 req/s) over two
replicas:

| Pool per replica | 640 req/s: p50 / p95 / p99 | 1,330 req/s: p50 / p95 / p99 | Peak connections in use |
|---|---|---|---|
| 20 (default) | 1.2-2.5 / 4.1-9.1 / 7.5-14 ms | 0.9-1.1 / 2.7-3.9 / 10.6-12.4 ms | 7 |
| 10 | 1.2 / 4.1 / 6.7 ms | 2.8 / 15.4 / 41.3 ms | 9 |
| 5 | 1.1-2.0 / 3.8-8.8 / 6.0-41 ms | 0.9-1.5 / 2.7-7.2 / 5.5-17.3 ms | 4 |

(Ranges are two interleaved runs each, quiet machine, zero errors throughout.)
No pool size made a difference beyond run-to-run noise: at 1,330 req/s over
two replicas no replica used more than 9 connections at once. So the default
stays 20, and **lowering it to 10 to run more replicas costs nothing
measurable at these rates**: with 10, eight pods x 11 connections (seven
replicas plus a rolling update's extra one) fit under 97. Under overload a small pool queues requests in the
app instead of in Postgres, which is where you want them.

### 4. Profiling endpoint (added, off by default)

There was no way to profile a running instance. `PPROF_ADDR` now starts Go's
`net/http/pprof` on its **own listener**, never on the app router, and only on
a loopback address (anything else is refused at startup), so it is reachable
only by `kubectl port-forward` or `docker exec`, never through a Service or the
ingress. Unset (the default) means no endpoint exists. Tests:
`TestPprofOffByDefault`, `TestPprofRefusesNonLoopbackAddresses`,
`TestNothingServesDefaultServeMux` (importing `net/http/pprof` registers
handlers on `http.DefaultServeMux`, so no code may serve that mux).

A CPU profile of the dashboard scenario shows no single hot spot in the app:
syscalls (network I/O) are about a quarter, JSON encoding under 10 %, the
rest spread over pgx and the runtime. The app is not where the time goes.

### Checked, not changed

- **Where the time goes.** Per request the database spends about 1.2 ms of CPU
  and the app about 0.9 ms. Most of the database's share is three queries every
  authenticated request makes before its handler (session, user, plus the
  handler's own). Per-query work belongs to the query/index review, not here.
- **SSE per-stream cost and broker locking.** 2,000 streams on one 1-CPU
  replica: 125 MiB peak (about 60 KiB per stream, from 30 MiB idle), and at
  40 writes/s, each fanned out to a group of four, 6,380 of 6,380 events
  arrived, p50 / p95 / p99 delivery 6 / 44 / 103 ms on the loaded machine,
  using about 10 % of the CPU. Over two replicas (1,000 streams each, every
  event crossing instances): 72 MiB each, delivery 1 / 4 / 7 ms. No stream failed
  or missed an event in any run, and the broker's `RWMutex` did not show up in
  profiles.
- **Timeouts.** The server already sets read-header, read, write and idle
  timeouts (`cmd/server/main.go`), SSE clears only its own write deadline, and
  every `pg_notify` has a 3 s timeout.
- **`cleanup-ping`.** Every 5 minutes each replica publishes one `NOTIFY` per
  user it holds a stream for (2,000 streams: 2,000 notifications, all heard by
  every replica). It is cheap at this scale (a second of serial publishing per
  5 minutes) and was not changed; it duplicates the 25 s keepalive and is the
  first thing to drop if stream counts grow by an order of magnitude.

## Capacity

Quiet machine, one replica limited to **1 CPU** and 512 MiB, Postgres 18 on 4
threads, seeded as above. "Comfortable" is the highest rate tried with p95
under 70 ms; "saturated" is where latency took off.

| Workload | Comfortable | Saturated | App CPU per request | DB CPU per request |
|---|---|---|---|---|
| Dashboard mix (5.3 requests per load) | 400 loads/s = **2,100 req/s**, p95 67 ms | about 2,300 req/s | 0.3 ms | 0.6 ms |
| API v1 mix | **1,000 req/s**, p95 8 ms | below 2,000 req/s (p95 675 ms) | 0.35-0.4 ms | 0.7 ms |
| Password login | **14 logins/s**, p95 47 ms | about 20/s (CPU at 100 %) | about 35 ms per login | 3 ms |
| SSE streams | **2,000 streams** in 125 MiB | not reached | - | - |

Two replicas (2 CPUs) carried the dashboard mix at **3,170 req/s** (600 loads/s,
p95 167 ms) and saturated near 3,000-3,200 req/s, where Postgres was busy on
about 2.5 of its 4 threads: the database, not the app, is the next limit.

**In one line: one replica with 1 CPU handles about 2,000 requests/s of the
app's own traffic (or 1,000-1,500/s of API traffic), about 15-20 logins/s, and
2,000 open realtime streams in about 125 MiB; plan about 0.7 ms of database CPU
per request.**

Rules of thumb that follow:

- **Database CPU, not app CPU, is what to scale first.** Every request costs
  Postgres about twice what it costs the app.
- **Memory.** 256 MiB per replica covers logins (one argon2id slot per CPU) and
  thousands of streams. Under overload, requests queue in the app and memory
  grows with them (410 MiB at 1,935 queued requests), so keep a limit with
  headroom, or rate-limit in front.
- **Connections.** `(replicas + 1) x (DB_POOL_MAX_CONNS + 1)` must fit under
  `max_connections` minus reserved slots. On a 100-connection cluster the
  default 20 allows three replicas; `DB_POOL_MAX_CONNS=10` allows seven.
- **Logins** are the only CPU-heavy request (about 100 times a dashboard read).
  A burst beyond about 20/s per CPU queues; it no longer crashes the pod.
