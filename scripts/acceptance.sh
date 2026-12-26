#!/usr/bin/env bash
# --live uses an authenticated model, public documentation and actual archives.
# --full exercises local fixtures and host integrations only.
# --managed requires an operator-pinned local installation with all clients.
# --owner also requires a fresh witness directory on a second volume.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-}" == "--owner" ]]; then
  shift
  exec bash scripts/l1_owner_verify.sh "$@"
fi
if [[ "${1:-}" == "--managed" ]]; then
  shift
  exec bash scripts/l1_managed_verify.sh "$@"
fi
if [[ "${1:-}" == "--first-use" ]]; then
  shift
  exec python3 -B scripts/first_use/compare.py "$@"
fi
if [[ "${1:-}" == "--live" ]]; then
  shift
  exec python3 -B scripts/live/acceptance.py "$@"
fi
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != "--full" ) ]]; then
  echo "usage: bash scripts/acceptance.sh [--full | --managed INSTALLATION PIN OUT | --owner INSTALLATION PIN OUT WITNESSES | --live [options] | --first-use [options]]" >&2
  exit 2
fi
if [[ $# -eq 1 ]]; then
  test -n "$(printenv CODEX_BIN || true)" && test -x "$CODEX_BIN" &&
    test -n "$(printenv CHROME_MCP_JS || true)" && test -f "$CHROME_MCP_JS" || {
    echo 'Set CODEX_BIN and CHROME_MCP_JS to local host binaries' >&2
    exit 2
  }
fi
mkdir -p proxy/target
run_dir="$(mktemp -d "$PWD/proxy/target/acceptance.XXXXXXXX")"
echo "Local test records in $run_dir"
mkdir -p "$run_dir/tmp" "$run_dir/home"
export TMPDIR="$run_dir/tmp" RUST_TEST_THREADS=1 PYTHONDONTWRITEBYTECODE=1
export AGENT_GUARD_HOME="$run_dir/guard" AGENT_GUARD_USER_HOME="$run_dir/home"
export AGENT_GUARD_KERNEL="$PWD/kernel/.lake/build/bin/agent-guard-kernel"
export AGENT_GUARD_PROXY="$PWD/proxy/target/release/agent-guard-proxy"
export AGENT_GUARD_NO_USER_MCP=1
unset AGENT_GUARD_SESSION AGENT_GUARD_SIMULATION AGENT_GUARD_SIGNING_KEY_FILE AGENT_GUARD_SIGNING_KEY
record() {
  local name="$1"
  shift
  echo "Running $name"
  if ! "$@" >"$run_dir/$name.log" 2>&1; then
    tail -45 "$run_dir/$name.log" >&2
    exit 1
  fi
}
record build bash scripts/build.sh
record rustfmt cargo fmt --manifest-path proxy/Cargo.toml --all -- --check
record proofs bash scripts/verify-proofs.sh
record root "$AGENT_GUARD_PROXY" check
record example "$AGENT_GUARD_PROXY" check --agents-md examples/review-policy.md
record holds "$AGENT_GUARD_PROXY" check --agents-md examples/records-hold.md
record trace "$AGENT_GUARD_PROXY" simulate --agents-md examples/AGENTS.protocol.md --trace examples/trace.sample.json
record python python3 -m unittest discover -s sdk/python/tests -v
record typescript node sdk/typescript/test.ts
record l1 python3 scripts/l1_acceptance.py
record l1-kernel python3 -B scripts/l1_kernel_acceptance.py --kernel "$PWD/kernel/.lake/build/bin/agent-guard-l1"
record keyless-sdk python3 -B scripts/first_use/test_replay.py -v
mkdir -p "$run_dir/first-use/bin"
cp "$AGENT_GUARD_PROXY" "$AGENT_GUARD_KERNEL" "$run_dir/first-use/bin/"
tar -czf "$run_dir/package.tar.gz" -C "$run_dir" first-use
record first-use python3 -B scripts/first_use/regression.py --archive "$run_dir/package.tar.gz" --out "$run_dir/first-use.json"
record policy-lines python3 scripts/live/audit_inputs.py --out "$run_dir/policy-omissions.json"
record regression python3 scripts/review_regression.py
record workflows python3 scripts/workflow_acceptance.py
record differential python3 scripts/fuzz_differential.py --policies 200 --steps 50 --sessions 25
record evaluation python3 evals/run_eval.py --provider simulated --out "$run_dir/evaluation.md"
if [[ $# -eq 1 ]]; then
  if [[ "$(uname -s)" == "Darwin" ]]; then
    record l1-deployment python3 -B scripts/l1_runtime_acceptance.py --build --prove-run --out "$run_dir/l1-deployment"
  fi
  if grep -q 'skipped' "$run_dir/workflows.log"; then
    echo 'A required host test was skipped' >&2
    exit 1
  fi
  record benchmark python3 benchmarks/run_benchmark.py --out "$run_dir/benchmark.md" --out-zh "$run_dir/benchmark.zh-CN.md" --json "$run_dir/benchmark.json"
fi
echo "Acceptance passed. Logs and reports in $run_dir"
