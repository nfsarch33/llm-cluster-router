#!/usr/bin/env bash
# live-checks.sh - the checks that need the local serving stack, run from a
# timer on the machine that serves.
#
# This repository is public, so its workflows run on GitHub-hosted runners
# only (scripts/ci/check-runner-labels.sh keeps it that way). The checks here
# need the local router and the local model on loopback. On a hosted runner
# they would skip and read green, so a timer runs them here instead.
#
# The code under test is a clean checkout of main: a shallow clone of the
# repository, removed when the run ends. The script itself is the checker, so
# the copy a timer runs is kept on main by its own deploy.
#
# A step that cannot run is a failure, not a skip. An absent router or model,
# a missing router token, or a live suite that skipped a test all end the run
# with RESULT fail. The workflows this script replaces skipped in those cases.
#
# Usage: live-checks.sh e2e | eval | all
#        live-checks.sh --self-test   (stubbed stack, a local clone source)
# Env:
#   LLM_ROUTER_TOKEN      the router's token; the authenticated probes need it
#   HELIXCHANNEL_*        the live regression suite's own variables, read by
#                         internal/channel/live_e2e_test.go
#   LIVE_CHECKS_SOURCE    git URL to clone main from; the default is this
#                         repository's module path (its go.mod), over https
#   LIVE_CHECKS_OUT       where eval writes; default $HOME/runs/live-checks
set -euo pipefail

ROUTER=http://127.0.0.1:8787
MODEL_URL=http://127.0.0.1:8010
MODEL=qwen3.8-27b-local
# The default clone source is this repository's own module path (go.mod), so
# the script names no account: a timer's checkout is this repository.
MODULE=$(sed -n 's/^module //p' "$(dirname "$0")/../../go.mod" 2>/dev/null || true)
SOURCE="${LIVE_CHECKS_SOURCE:-https://$MODULE}"
OUT="${LIVE_CHECKS_OUT:-$HOME/runs/live-checks}"
FAILS=0

ok()   { echo "ok    $1"; }
fail() { echo "FAIL  $1${2:+: $2}"; FAILS=$((FAILS + 1)); }

check_router() {
  if curl -sf --max-time 5 "$ROUTER/healthz" >/dev/null; then ok "Router health"
  else fail "Router health" "nothing answers on $ROUTER"; fi
}

check_model() {
  if curl -sf --max-time 5 "$MODEL_URL/health" >/dev/null; then ok "Local model health"
  else fail "Local model health" "nothing answers on $MODEL_URL"; fi
}

# The negative control needs no credential: a router that silently stopped
# requiring auth must red the run, not pass the authenticated probes for the
# wrong reason.
check_auth_gate() {
  local code
  # || true on this probe and the agent gate's: with nothing listening curl exits 7,
  # and under set -e that ended the run with no RESULT line. curl prints
  # 000 then, and the case below reports it as a failure.
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 "$ROUTER/v1/chat/completions" \
    -H 'Content-Type: application/json' \
    -d '{"model":"'"$MODEL"'","messages":[{"role":"user","content":"hi"}],"max_tokens":8}') || true
  case "$code" in
    401) ok "Auth gate regression (unauthenticated request refused with 401)";;
    *) fail "Auth gate regression" "unauthenticated /v1/chat/completions returned $code, want 401";;
  esac
}

check_token() {
  if [ -n "${LLM_ROUTER_TOKEN:-}" ]; then ok "Router token present"
  else fail "Router token present" "the router is serving and LLM_ROUTER_TOKEN is unset; the authenticated probes cannot run"; fi
}

check_round_trip() {
  local resp
  [ -n "${LLM_ROUTER_TOKEN:-}" ] || { fail "Chat round-trip through router" "no router token"; return; }
  resp=$(curl -sf --max-time 240 "$ROUTER/v1/chat/completions" \
    -H 'Content-Type: application/json' -H "Authorization: Bearer $LLM_ROUTER_TOKEN" \
    -d '{"model":"'"$MODEL"'","messages":[{"role":"user","content":"Reply with exactly: E2E-OK"}],"max_tokens":200,"temperature":0}') \
    || { fail "Chat round-trip through router" "curl rc $?"; return; }
  if printf '%s' "$resp" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["choices"][0]["message"]["content"], "empty completion"
assert d["usage"]["completion_tokens"] > 0, "no tokens generated"
print("round-trip OK:", d["usage"])'; then ok "Chat round-trip through router"
  else fail "Chat round-trip through router" "the answer has no content or no completion tokens"; fi
}

# An enabled agent gets 200 and a disabled one 403, and both are answers from
# the gate. A 401 is not: it means the token is wrong.
check_agent_gate() {
  local code
  [ -n "${LLM_ROUTER_TOKEN:-}" ] || { fail "Agent gate regression" "no router token"; return; }
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 240 "$ROUTER/v1/chat/completions" \
    -H 'Content-Type: application/json' -H 'X-Helixon-Agent: codex' -H "Authorization: Bearer $LLM_ROUTER_TOKEN" \
    -d '{"model":"'"$MODEL"'","messages":[{"role":"user","content":"hi"}],"max_tokens":8}') || true
  case "$code" in
    200|403) ok "Agent gate regression (the codex probe answered $code)";;
    401) fail "Agent gate regression" "the probe got 401: the token is wrong, not a gate decision";;
    *) fail "Agent gate regression" "unexpected status $code";;
  esac
}

check_policy() {
  if go run scripts/validate-smartroute.go configs/smartroute.example.yml; then ok "Smartroute policy validation"
  else fail "Smartroute policy validation" "the shipped example no longer loads"; fi
}

# The suite skips what its variables do not name. On the timer that is a hole
# in the cover, so every skip fails the run and is counted. The command is
# the Makefile's own live-e2e target, the one the workflow ran.
check_live_suite() {
  local log skipped
  log=$(mktemp)
  if make live-e2e 2>&1 | tee "$log"; then
    skipped=$(grep -c -- '--- SKIP:' "$log" || true)
    if [ "$skipped" -gt 0 ]; then fail "Live E2E + regression" "$skipped test(s) skipped; the HELIXCHANNEL_* variables name less than the timer must cover"
    else ok "Live E2E + regression"; fi
  else fail "Live E2E + regression" "go test failed; its output is above"; fi
  rm -f "$log"
}

run_bench() { # name concurrency
  go run . bench -url "$MODEL_URL" -model "$MODEL" -requests 8 -concurrency "$2" -max-tokens 192 -output "$OUT/bench-$1.json"
}

eval_checks() {
  mkdir -p "$OUT"
  if run_bench c1 1; then ok "Perf bench (concurrency 1)"; else fail "Perf bench (concurrency 1)"; fi
  if run_bench c4 4; then ok "Perf bench (concurrency 4)"; else fail "Perf bench (concurrency 4)"; fi
  if [ -x "$HOME/runs/fleet-bench" ]; then
    if "$HOME/runs/fleet-bench" -mode matrix -corpus v300-baseline -endpoint "$ROUTER/v1" -model "$MODEL" -out "$OUT/matrix.json"; then
      ok "Quality matrix (fleet-bench)"
    else fail "Quality matrix (fleet-bench)"; fi
  else
    fail "Quality matrix (fleet-bench)" "fleet-bench is not installed at $HOME/runs/fleet-bench; a step that cannot run is a failure"
  fi
  python3 - "$OUT" <<'PY'
import json, pathlib, sys
out = pathlib.Path(sys.argv[1])
for f in sorted(out.glob("*.json")):
    d = json.loads(f.read_text())
    keys = [k for k in d if any(x in k for x in ("tok", "ttft", "latency", "pass", "success", "total"))]
    print(f.name, {k: d[k] for k in keys[:8]})
PY
}

e2e_checks() {
  check_router
  check_model
  check_auth_gate
  check_token
  check_round_trip
  check_agent_gate
  check_policy
  check_live_suite
}

self_test() {
  local t pass=0 bad=0 self
  self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
  t=$(mktemp -d)
  mkdir -p "$t/bin" "$t/tmp"
  cat > "$t/bin/curl" <<'EOF'
#!/usr/bin/env bash
# stub curl: answers by URL path and by the headers sent
url=""; for a in "$@"; do case "$a" in http://*) url="$a";; esac; done
case "$url" in
  */healthz) exit "${STUB_ROUTER:-0}";;
  */health)  exit "${STUB_MODEL:-0}";;
  */v1/chat/completions)
    # the router-down case is dead on this path too, as a closed port is
    [ -n "${STUB_ROUTER:-}" ] && exit 7
    auth=0; agent=0; w=0
    for a in "$@"; do
      case "$a" in "Authorization: Bearer "*) auth=1;; "X-Helixon-Agent: "*) agent=1;; -w) w=1;; esac
    done
    if [ "$w" = 1 ]; then
      if [ "$auth" = 0 ]; then echo "${STUB_UNAUTH:-401}"; elif [ "$agent" = 1 ]; then echo "${STUB_AGENT:-403}"; else echo 200; fi
      exit 0
    fi
    echo '{"choices":[{"message":{"content":"E2E-OK"}}],"usage":{"completion_tokens":3}}'
    exit "${STUB_CHAT:-0}";;
  *) echo "stub curl: unexpected $*" >&2; exit 9;;
esac
EOF
  cat > "$t/bin/go" <<'EOF'
#!/usr/bin/env bash
# stub go: runs only inside the clean checkout of main (main's marker file, HEAD at origin/main,
# and the files the step names), then answers a canned output
case "$*" in version) echo "go version stub"; exit 0;; esac
[ -f MARKER ] && [ -n "$(git rev-parse origin/main 2>/dev/null)" ] \
  && [ "$(git rev-parse HEAD 2>/dev/null)" = "$(git rev-parse origin/main 2>/dev/null)" ] \
  || { echo "stub go: not in the clean checkout of main ($PWD)" >&2; exit 9; }
case "$*" in
  *"run scripts/validate-smartroute.go"*)
    [ -f scripts/validate-smartroute.go ] && [ -f configs/smartroute.example.yml ] || { echo "stub go: main's policy files are not here ($PWD)" >&2; exit 9; }
    echo "stub go: policy ok"; exit "${STUB_POLICY:-0}";;
  *"-run TestLive_"*)
    [ -d internal/channel ] || { echo "stub go: main's channel package is not here ($PWD)" >&2; exit 9; }
    if [ "${STUB_LIVE:-ok}" = skip ]; then
      echo "--- SKIP: TestLive_Health (0.00s)"; echo "live_e2e_test.go:45: HELIXCHANNEL_LIVE_BASE unset"
      echo "ok  	example/internal/channel	0.500s"; exit 0
    fi
    echo "--- PASS: TestLive_ChatCompletionRoundTrip (0.30s)"
    echo "ok  	example/internal/channel	0.700s"; exit "${STUB_LIVE_RC:-0}";;
  *"run . bench"*)
    out=""; prev=""
    for a in "$@"; do [ "$prev" = "-output" ] && out="$a"; prev="$a"; done
    printf '{"requests":8,"total":8,"success":8}\n' > "$out"; exit 0;;
  *) echo "stub go: unexpected $*" >&2; exit 9;;
esac
EOF
  chmod +x "$t/bin/curl" "$t/bin/go"
  # every case runs under its own HOME, so nothing installed under the real one (fleet-bench,
  # for one) is reached; the matrix row gets a stub in its HOME
  mkdir -p "$t/home" "$t/home-fb/runs"
  # shellcheck disable=SC2016  # the $ expressions are the stub's own text, written to its file
  printf '#!/usr/bin/env bash\nprintf "{\\"prompts\\":50,\\"pass\\":50,\\"total\\":50}\\n" > "${@: -1}"\necho "stub fleet-bench: $*"\n' > "$t/home-fb/runs/fleet-bench"
  chmod +x "$t/home-fb/runs/fleet-bench"
  # the clone source of every case: a repository whose main carries a marker file, the Makefile's
  # live-e2e target and the files the steps name. Hooks are off in this throwaway repository: a
  # host's global commit-msg hook would refuse a fixture message.
  git init -q --bare "$t/origin.git"
  git init -q -b main "$t/seed"
  git -C "$t/seed" config core.hooksPath /dev/null
  ( cd "$t/seed" && echo marker > MARKER && mkdir -p scripts configs internal/channel \
    && touch scripts/validate-smartroute.go configs/smartroute.example.yml internal/channel/live_e2e_test.go go.mod \
    && printf 'live-e2e:\n\tgo test -tags=live_e2e -count=1 -v -run TestLive_ ./internal/channel/\n' > Makefile \
    && git add . \
    && git -c user.name=self-test -c user.email=self-test@example.invalid commit -q -m 'chore: the self-test fixture' \
    && git push -q "$t/origin.git" main )
  run_case() { # name mode expected-rc [VAR=value ...]
    local name="$1" mode="$2" want="$3" log rc
    shift 3
    log="$t/$name.log"
    rc=0
    ( cd "$t" && env PATH="$t/bin:$PATH" HOME="$t/home" TMPDIR="$t/tmp" LIVE_CHECKS_SOURCE="file://$t/origin.git" \
        LIVE_CHECKS_OUT="$t/out-$name" LLM_ROUTER_TOKEN=self-test-token "$@" bash "$self" "$mode" ) > "$log" 2>&1 || rc=$?
    if [ "$rc" = "$want" ] && grep -q '^RESULT ' "$log" && [ -z "$(ls -A "$t/tmp")" ]; then
      pass=$((pass + 1)); echo "  [PASS] $name"
    else
      bad=$((bad + 1)); echo "  [FAIL] $name (rc $rc, expected $want)"; sed 's/^/      /' "$log"
    fi
  }
  run_case e2e-green            e2e 0
  run_case eval-green           eval 0 "HOME=$t/home-fb"
  run_case eval-matrix-missing  eval 1
  run_case eval-with-fleet-bench eval 0 "HOME=$t/home-fb"
  if grep -q 'stub fleet-bench' "$t/eval-with-fleet-bench.log" && [ -f "$t/out-eval-with-fleet-bench/matrix.json" ]; then
    pass=$((pass + 1)); echo "  [PASS] eval-with-fleet-bench wrote the matrix report"
  else
    bad=$((bad + 1)); echo "  [FAIL] eval-with-fleet-bench wrote the matrix report"
  fi
  run_case router-down          e2e 1 STUB_ROUTER=22
  run_case model-down           e2e 1 STUB_MODEL=22
  run_case auth-gate-open       e2e 1 STUB_UNAUTH=200
  run_case no-router-token      e2e 1 LLM_ROUTER_TOKEN=
  run_case agent-gate-401       e2e 1 STUB_AGENT=401
  run_case live-suite-skipped   e2e 1 STUB_LIVE=skip
  run_case live-suite-red       e2e 1 STUB_LIVE_RC=1
  run_case policy-red           e2e 1 STUB_POLICY=1
  run_case clone-source-missing e2e 1 LIVE_CHECKS_SOURCE=file://"$t/absent.git"
  rm -rf "$t"
  echo "PASS: $pass, FAIL: $bad"; [ "$bad" = 0 ]
}

case "${1:-}" in
  --self-test) self_test; exit $?;;
  e2e|eval|all) MODE="$1";;
  *) awk 'NR > 1 && !/^#/ {exit} NR > 1 {sub(/^# ?/, ""); print}' "$0"; exit 2;;
esac
if [ "$SOURCE" = "https://" ]; then
  echo "FAIL  no clone source: LIVE_CHECKS_SOURCE is unset and go.mod is not two directories above this script"
  echo "RESULT fail"; exit 2
fi

tree=$(mktemp -d "${TMPDIR:-/tmp}/live-checks.XXXXXX")
trap 'rm -rf "$tree"' EXIT
if ! git clone --quiet --depth 1 --branch main "$SOURCE" "$tree/src"; then
  echo "FAIL  clean checkout of main: could not clone $SOURCE"; echo "RESULT fail"; exit 1
fi
echo "live-checks $MODE: main at $(git -C "$tree/src" rev-parse --short HEAD), cloned from $SOURCE; $(go version)"
cd "$tree/src"
case "$MODE" in
  e2e) e2e_checks;;
  eval) eval_checks;;
  all) e2e_checks; eval_checks;;
esac
if [ "$FAILS" = 0 ]; then echo "RESULT ok"
else echo "RESULT fail ($FAILS step(s) failed)"; exit 1; fi
