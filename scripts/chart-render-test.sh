#!/usr/bin/env bash
# Render-assert tests for helm/schautrack. Run by .github/workflows/chart-lint.yml.
#
# Plain helm + grep/awk on purpose: the CI runner has helm but no yq, and the
# chart has no helm-unittest harness. Each check renders one value combination
# and asserts on the manifest text. Kept outside helm/ so `helm package` never
# ships it.
#
# Usage: scripts/chart-render-test.sh [chart-dir]   (default helm/schautrack)
set -uo pipefail

CHART="${1:-helm/schautrack}"
PW=(--set postgresql.auth.password=ci)
fails=0
pass() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1"; fails=$((fails + 1)); }

# render <show-only template> <helm args...>
render() {
  local t="$1"; shift
  helm template t "$CHART" --show-only "templates/$t" "$@"
}

# expect_line <name> <fixed line> <template> <args...>: rendered output has the line
expect_line() {
  local name="$1" line="$2" t="$3"; shift 3
  if render "$t" "$@" | grep -qxF -- "$line"; then pass "$name"; else fail "$name (missing: $line)"; fi
}

# expect_no <name> <regex> <template> <args...>: rendered output has no match
expect_no() {
  local name="$1" re="$2" t="$3"; shift 3
  local out
  if ! out="$(render "$t" "$@")"; then fail "$name (render failed)"; return; fi
  if grep -qE -- "$re" <<<"$out"; then fail "$name (unexpected: $re)"; else pass "$name"; fi
}

# --- INFRA-2: liveness must not depend on the database --------------------
expect_line "liveness probe uses /api/livez" "              path: /api/livez" \
  deployment.yaml "${PW[@]}"
live="$(render deployment.yaml "${PW[@]}" | awk '/livenessProbe:/{f=1} /readinessProbe:/{f=0} f && /path:/{print $2}')"
ready="$(render deployment.yaml "${PW[@]}" | awk '/readinessProbe:/{f=1} /lifecycle:/{f=0} f && /path:/{print $2}')"
[[ "$live" == "/api/livez" ]] && pass "liveness block path is /api/livez" || fail "liveness block path is '$live'"
[[ "$ready" == "/api/health" ]] && pass "readiness stays on /api/health" || fail "readiness path is '$ready'"

# --- Backlog 18: a startup probe shields slow migrations from liveness ---
# The app retries InitSchemaWithRetry (10 attempts, backoff 1 s doubling) before
# it listens: 511 s of sleep alone. The startup window must exceed that, or
# liveness kills the pod mid-retry.
dep="$(render deployment.yaml "${PW[@]}")"
start_path="$(awk '/startupProbe:/{f=1} /livenessProbe:/{f=0} f && /path:/{print $2}' <<<"$dep")"
[[ "$start_path" == "/api/livez" ]] && pass "startup probe renders on /api/livez" \
  || fail "startup probe path is '$start_path'"
period="$(awk '/startupProbe:/{f=1} /livenessProbe:/{f=0} f && /periodSeconds:/{print $2}' <<<"$dep")"
thresh="$(awk '/startupProbe:/{f=1} /livenessProbe:/{f=0} f && /failureThreshold:/{print $2}' <<<"$dep")"
if [[ "$period" =~ ^[0-9]+$ && "$thresh" =~ ^[0-9]+$ ]] && (( period * thresh > 511 )); then
  pass "startup window ${period}s x ${thresh} exceeds the 511 s migration backoff"
else
  fail "startup window '${period}' x '${thresh}' does not exceed the 511 s migration backoff"
fi
expect_no "startupProbe=null renders no startup probe" "startupProbe:" \
  deployment.yaml "${PW[@]}" --set startupProbe=null
if err="$(helm template t "$CHART" "${PW[@]}" --set startupProbe.tcpSocket.port=http 2>&1)"; then
  fail "startup probe with two handlers fails render"
elif grep -q "startupProbe: more than one probe handler" <<<"$err"; then
  pass "startup probe with two handlers fails render"
else
  fail "startup probe with two handlers failed for another reason: $err"
fi

# --- INFRA-3: boolean false must reach the ConfigMap ----------------------
for kv in enableRegistration:ENABLE_REGISTRATION trustProxy:TRUST_PROXY enableBarcode:ENABLE_BARCODE; do
  key="${kv%%:*}"; env="${kv##*:}"
  expect_line "config.$key=false renders $env" "  $env: \"false\"" \
    configmap.yaml "${PW[@]}" --set "config.$key=false"
  expect_line "config.$key=true renders $env" "  $env: \"true\"" \
    configmap.yaml "${PW[@]}" --set "config.$key=true"
  expect_no "config.$key unset omits $env" "^  $env:" configmap.yaml "${PW[@]}"
done
expect_line "enableRegistration=invite renders" '  ENABLE_REGISTRATION: "invite"' \
  configmap.yaml "${PW[@]}" --set config.enableRegistration=invite

# --- INFRA-4: no empty storageClassName by default -----------------------
expect_no "default PVC omits storageClassName" "storageClassName" postgresql-pvc.yaml "${PW[@]}"
expect_line 'storageClass "-" renders storageClassName ""' '  storageClassName: ""' \
  postgresql-pvc.yaml "${PW[@]}" --set postgresql.persistence.storageClass=-
expect_line "storageClass fast renders it" '  storageClassName: "fast"' \
  postgresql-pvc.yaml "${PW[@]}" --set postgresql.persistence.storageClass=fast

# --- INFRA-10: helm uninstall keeps the database PVC ---------------------
expect_line "PVC carries resource-policy keep" "    helm.sh/resource-policy: keep" \
  postgresql-pvc.yaml "${PW[@]}"
pvc="$(render postgresql-pvc.yaml "${PW[@]}" --set postgresql.persistence.annotations.x=z)"
if grep -qxF "    helm.sh/resource-policy: keep" <<<"$pvc" && grep -qxF "    x: z" <<<"$pvc" \
   && [[ "$(grep -c '^  annotations:' <<<"$pvc")" == 1 ]]; then
  pass "keep merges with user annotations under one key"
else
  fail "keep merges with user annotations under one key"
fi
expect_no 'resourcePolicy "" drops the annotation' "resource-policy" \
  postgresql-pvc.yaml "${PW[@]}" --set-string postgresql.persistence.resourcePolicy=

# --- INFRA-9: a bare install fails clearly, not silently -----------------
if err="$(helm template t "$CHART" 2>&1)"; then
  fail "bare render fails without postgresql.auth.password"
elif grep -q "postgresql.auth.password is required" <<<"$err"; then
  pass "bare render fails without postgresql.auth.password"
else
  fail "bare render failed for another reason: $err"
fi
helm template t "$CHART" --set existingSecret=mine >/dev/null 2>&1 \
  && pass "existingSecret needs no password" || fail "existingSecret needs no password"
helm template t "$CHART" --set postgresql.mode=cnpg >/dev/null 2>&1 \
  && pass "cnpg needs no password" || fail "cnpg needs no password"

# --- INFRA-19: a space in the password survives DATABASE_URL -------------
expect_line "space in password is %20 in DATABASE_URL" \
  '  DATABASE_URL: "postgres://schautrack:my%20pass@t-schautrack-postgresql:5432/schautrack"' \
  secret.yaml --set "postgresql.auth.password=my pass"
expect_line "plus in password stays %2B" \
  '  DATABASE_URL: "postgres://schautrack:a%2Bb@t-schautrack-postgresql:5432/schautrack"' \
  secret.yaml --set "postgresql.auth.password=a+b"

# --- INFRA-20: no duplicate keys in values.yaml ---------------------------
# A repeated mapping key silently replaces the earlier one. Checks every
# mapping level by tracking the key path per indentation depth.
# --- Whole numbers from a values file must not render as 1e+06 -------------
# A YAML number is a float64 in the template, and `quote` printed 1000000 as
# "1e+06": the app used to fall back to the default on it and now refuses to
# start. Values files (not --set) are the path that produces floats.
big="$(render configmap.yaml "${PW[@]}" -f <(printf '%s\n' 'smtp:' '  port: 1000000' 'ai:' '  dailyLimit: 1000000' \
  'config:' '  rateLimit:' '    auth: 1000000' '    strict: 1000000' '    api: 1000000' '    apiToken: 1000000' \
  '    barcode: 1000000' '    linkRequest: 1000000'))"
n_big="$(grep -cE '^  (SMTP_PORT|AI_DAILY_LIMIT|RATE_LIMIT_[A-Z_]+): "1000000"$' <<<"$big")"
if [[ "$n_big" == 8 ]] && ! grep -q 'e+' <<<"$big"; then
  pass "large whole numbers render as digits, not 1e+06"
else
  fail "large whole numbers: $n_big of 8 rendered as digits: $(grep -E 'e\+' <<<"$big" | tr -d ' ')"
fi
expect_line "string rate limit passes through" '  RATE_LIMIT_AUTH: "25"' configmap.yaml "${PW[@]}" --set-string config.rateLimit.auth=25

dups="$(awk '
  /^[[:space:]]*#/ || /^[[:space:]]*$/ || /^[[:space:]]*-/ { next }
  match($0, /^ *[A-Za-z0-9_.-]+:/) {
    ind = index($0, substr($0, match($0, /[^ ]/), 1)) - 1
    key = substr($0, ind + 1); sub(/:.*/, "", key)
    path[ind] = key
    for (k in path) if (k + 0 > ind) delete path[k]
    p = ""; for (i = 0; i < ind; i += 2) p = p "." path[i]
    full = p "." key
    if (seen[full]++) print full
  }' "$CHART/values.yaml")"
[[ -z "$dups" ]] && pass "values.yaml has no duplicate keys" || fail "duplicate keys in values.yaml: $dups"

# --- Load test: pool size and argon2id concurrency reach the app ---------
expect_line "config.dbPoolMaxConns reaches DB_POOL_MAX_CONNS" '  DB_POOL_MAX_CONNS: "8"' \
  configmap.yaml "${PW[@]}" --set config.dbPoolMaxConns=8
expect_line "config.passwordHashConcurrency reaches PASSWORD_HASH_CONCURRENCY" '  PASSWORD_HASH_CONCURRENCY: "2"' \
  configmap.yaml "${PW[@]}" --set config.passwordHashConcurrency=2
expect_no "unset pool size leaves the app default" 'DB_POOL_MAX_CONNS|PASSWORD_HASH_CONCURRENCY' \
  configmap.yaml "${PW[@]}"

if (( fails )); then echo "$fails check(s) failed"; exit 1; fi
echo "all chart render checks passed"
