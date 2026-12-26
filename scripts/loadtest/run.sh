#!/usr/bin/env bash
# Load-test harness driver. See docs/load-testing.md.
#
#   scripts/loadtest/run.sh up [replicas]          build + start db and 1 or 2 app replicas, seed
#                                                  (APP_IMAGE=<tag>: run that image, no build)
#   scripts/loadtest/run.sh dashboard|v1|login     run a k6 scenario (RATE=<it/s> DURATION=<60s>)
#   scripts/loadtest/run.sh sse                    SSE streams + fan-out (STREAMS, WRITES, DURATION)
#   scripts/loadtest/run.sh profile [secs] [app1]  CPU profile of a replica while a scenario runs
#   scripts/loadtest/run.sh down                   remove the stack
#
# Each scenario writes results/<stamp>-<scenario>/: k6's summary.json (or
# sse.json), stats.csv (app CPU and memory every 2 s, from docker stats) and
# pool.csv (each replica's /api/health pool gauges), and prints a one-screen
# summary. Never point it at a real deployment: it seeds fixed credentials.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
compose=(docker compose -f "$here/compose.yml")
K6_IMAGE=${K6_IMAGE:-grafana/k6:1.4.2}
GO_IMAGE=${GO_IMAGE:-golang:1.27.5-alpine}
GEN_CPUSET=${GEN_CPUSET:-8-11}
USERS=${USERS:-2000}
DURATION=${DURATION:-60s}

replicas() {
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -c '^app' || true
}

targets() {
  if [ "$(replicas)" -ge 2 ]; then echo "http://127.0.0.1:${APP1_PORT:-3191},http://127.0.0.1:${APP2_PORT:-3192}"; else echo "http://127.0.0.1:${APP1_PORT:-3191}"; fi
}

gotool() {
  docker run --rm --network host --cpuset-cpus "$GEN_CPUSET" \
    -v "$repo":/src:ro -w /src -v schautrack-load-gomod:/go/pkg/mod -v schautrack-load-gocache:/root/.cache/go-build \
    -e CGO_ENABLED=0 "$GO_IMAGE" go run ./scripts/loadtest/tool "$@"
}

# sample <dir>: docker stats + pool gauges every 2 s until killed.
sample() {
  local dir=$1
  echo "t,container,cpu_pct,mem" >"$dir/stats.csv"
  echo "t,replica,total,idle,acquired,max,empty_acquire_total" >"$dir/pool.csv"
  while :; do
    local t; t=$(date +%s)
    docker stats --no-stream --format '{{.Name}},{{.CPUPerc}},{{.MemUsage}}' \
      $("${compose[@]}" ps -q app1 app2 db 2>/dev/null) 2>/dev/null \
      | sed "s|^|$t,|; s|%||; s| / [^,]*$||" >>"$dir/stats.csv" || true
    for p in "${APP1_PORT:-3191}" "${APP2_PORT:-3192}"; do
      curl -fsS -m 2 "http://127.0.0.1:$p/api/health" 2>/dev/null \
        | sed -n 's/.*"pool":{\([^}]*\)}.*/\1/p' \
        | awk -v t="$t" -v p="$p" -F'[:,]' '{for(i=1;i<NF;i+=2){gsub(/"/,"",$i);v[$i]=$(i+1)} print t","p","v["totalConns"]","v["idleConns"]","v["acquiredConns"]","v["maxConns"]","v["emptyAcquireTotal"]}' \
        >>"$dir/pool.csv" || true
    done
    sleep 2
  done
}

# cpu_usage: "<service> <usage_usec> <nr_throttled>" for each running container.
# CPU time is what makes numbers comparable on a busy host: latency depends on
# what else the machine is doing, CPU-seconds per request do not.
cpu_usage() {
  local svc id f
  for svc in app1 app2 db; do
    id=$("${compose[@]}" ps -q "$svc" 2>/dev/null) || continue
    [ -n "$id" ] || continue
    f=/sys/fs/cgroup/system.slice/docker-$id.scope/cpu.stat
    [ -r "$f" ] || continue
    echo "$svc $(awk '$1=="usage_usec"{u=$2} $1=="nr_throttled"{t=$2} END{print u, t}' "$f")"
  done
}

summarize() {
  local dir=$1
  echo "host load average: $(cat "$dir/loadavg.before") -> $(cut -d' ' -f1-3 /proc/loadavg)"
  cpu_usage >"$dir/cpu.after"
  local reqs
  reqs=$(python3 -c 'import json,sys; print(int(json.load(open(sys.argv[1]))["metrics"]["http_reqs"]["count"]))' "$dir/summary.json" 2>/dev/null || echo 0)
  join "$dir/cpu.before" "$dir/cpu.after" | awk -v r="$reqs" '{cpu=($4-$2)/1e6; printf "%-5s cpu %7.2f s%s  throttled periods %d\n", $1, cpu, (r>0 ? sprintf("  = %.2f ms per request", cpu*1000/r) : ""), $5-$3}'
  echo "--- resources (peak during the run) ---"
  awk -F, 'NR>1 {c=$2; cpu=$3+0; if (cpu>mc[c]) mc[c]=cpu; m=$4; if (m ~ /GiB/) {v=m+0; v*=1024} else if (m ~ /MiB/) {v=m+0} else if (m ~ /KiB/) {v=(m+0)/1024} else v=m+0; if (v>mm[c]) mm[c]=v; sc[c]+=cpu; n[c]++}
    END {for (c in mc) printf "%-30s cpu peak %6.1f%%  avg %6.1f%%  mem peak %7.1f MiB\n", c, mc[c], sc[c]/n[c], mm[c]}' "$dir/stats.csv"
  awk -F, 'NR>1 {r=$2; if ($5>a[r]) a[r]=$5; if ($3>tt[r]) tt[r]=$3; mx[r]=$6; if (!(r in first)) first[r]=$7; last[r]=$7}
    END {for (r in a) printf "replica :%s pool acquired peak %d, total peak %d of max %d, empty-acquire waits during run %d\n", r, a[r], tt[r], mx[r], last[r]-first[r]}' "$dir/pool.csv"
}

run_k6() {
  local scenario=$1 dir=$2
  docker run --rm --user "$(id -u):$(id -g)" --network host --cpuset-cpus "$GEN_CPUSET" -v "$here/k6":/scripts:ro -v "$dir":/out \
    -e TARGETS="$(targets)" -e USERS="$USERS" -e RATE="${RATE:-50}" -e DURATION="$DURATION" \
    "$K6_IMAGE" run --quiet --summary-export /out/summary.json "/scripts/$scenario.js" >"$dir/k6.log" 2>&1 || true
  python3 - "$dir/summary.json" <<'PY' || tail -30 "$dir/k6.log"
import json, sys
m = json.load(open(sys.argv[1]))["metrics"]
def g(k, f, d=0): return m.get(k, {}).get(f, d)
print(f"reqs {g('http_reqs','count'):.0f} ({g('http_reqs','rate'):.1f}/s)  iterations {g('iterations','rate'):.1f}/s  "
      f"dropped {g('dropped_iterations','count'):.0f}  failed {100*g('http_req_failed','value'):.2f}%  vus max {g('vus_max','max'):.0f}")
for k in sorted(m):
    if k.startswith("http_req_duration"):
        v = m[k]
        print(f"  {k[len('http_req_duration'):] or '{all}':28} p50 {v['med']:8.1f}  p95 {v['p(95)']:8.1f}  p99 {v['p(99)']:8.1f}  max {v['max']:8.1f} ms")
PY
}

cmd=${1:-}
case "$cmd" in
  up)
    n=${2:-1}
    services=(db app1); [ "$n" -ge 2 ] && services+=(app2)
    [ "$n" -ge 2 ] || "${compose[@]}" rm -sf app2 >/dev/null 2>&1 || true
    build=--build; [ -n "${APP_IMAGE:-}" ] && build=--no-build
    "${compose[@]}" up -d $build --force-recreate --wait "${services[@]}"
    gotool seed -db postgresql://schautrack:loadpass@127.0.0.1:${DB_PORT:-55442}/schautrack -users "$USERS" -group 4
    ;;
  profile)
    secs=${2:-20} svc=${3:-app1}
    out="$here/results/$(date +%Y%m%d-%H%M%S)-$svc-cpu.pprof"
    mkdir -p "$here/results"
    "${compose[@]}" exec -T "$svc" wget -qO- "http://127.0.0.1:6060/debug/pprof/profile?seconds=$secs" >"$out"
    echo "$out  (go tool pprof -top $out)"
    ;;
  down)
    "${compose[@]}" down -v
    ;;
  dashboard|v1|login|sse)
    dir="$here/results/$(date +%Y%m%d-%H%M%S)-$cmd-r$(replicas)"
    mkdir -p "$dir"
    cut -d' ' -f1-3 /proc/loadavg >"$dir/loadavg.before"
    cpu_usage >"$dir/cpu.before"
    sample "$dir" & sampler=$!
    trap 'kill $sampler 2>/dev/null || true' EXIT
    if [ "$cmd" = sse ]; then
      gotool sse -targets "$(targets)" -streams "${STREAMS:-500}" -users "${SSE_USERS:-$USERS}" \
        -writes "${WRITES:-10}" -duration "$DURATION" -ramp "${RAMP:-20s}" | tee "$dir/sse.json"
    else
      run_k6 "$cmd" "$dir"
    fi
    kill $sampler 2>/dev/null || true
    summarize "$dir"
    echo "results: $dir"
    ;;
  *)
    sed -n '2,14p' "$0"; exit 2
    ;;
esac
