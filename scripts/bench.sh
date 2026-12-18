#!/usr/bin/env bash
set -euo pipefail

ITERATIONS="${1:-1000}"
if ! [[ "$ITERATIONS" =~ ^[0-9]+$ ]] || [ "$ITERATIONS" -lt 1 ]; then
    echo "Usage: $0 [iterations>=1]" >&2
    exit 1
fi

SAMPLES=$((ITERATIONS / 50))
if [ "$SAMPLES" -lt 5 ]; then
    SAMPLES=5
elif [ "$SAMPLES" -gt 20 ]; then
    SAMPLES=20
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

now_ns() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import time; print(time.perf_counter_ns())'
    else
        date +%s%N
    fi
}

measure_cmd() {
    local label="$1"
    shift
    local tmp_samples
    tmp_samples="$(mktemp)"
    local i t_start t_end elapsed_ms
    for ((i = 0; i < SAMPLES; i++)); do
        t_start="$(now_ns)"
        "$@" >/dev/null
        t_end="$(now_ns)"
        elapsed_ms="$(awk -v s="$t_start" -v e="$t_end" 'BEGIN { printf "%.3f", (e - s) / 1000000.0 }')"
        printf '%s\n' "$elapsed_ms" >>"$tmp_samples"
    done

    sort -n "$tmp_samples" | awk -v label="$label" -v n="$SAMPLES" '
        function idx(pct, total, r) {
            r = int((pct * total + 99) / 100)
            if (r < 1) r = 1
            if (r > total) r = total
            return r
        }
        { vals[NR] = $1 }
        END {
            p50 = vals[idx(50, NR)]
            p95 = vals[idx(95, NR)]
            p99 = vals[idx(99, NR)]
            printf "%s: samples=%d p50_ms=%.2f p95_ms=%.2f p99_ms=%.2f\n", label, n, p50, p95, p99
        }
    '
    rm -f "$tmp_samples"
}

echo "=== Wardline Linux / Unix Release Benchmark (cli_samples=${SAMPLES}) ==="

echo "[1/3] Building --release binary and precompiling microbenchmark tests (outside timing)..."
cargo build -j1 --release --bin wardline
cargo test -j1 --release -p wardline-policy --test timing --no-run
cargo test -j1 --release -p wardline-log --test throughput --no-run
cargo test -j1 --release -p wardline-guard --test memory_rss --no-run

WARDLINE_BIN="${REPO_ROOT}/target/release/wardline"
if [ ! -x "$WARDLINE_BIN" ]; then
    echo "Expected release binary at ${WARDLINE_BIN}" >&2
    exit 1
fi

echo ""
echo "[2/3] Running internal --release Rust microbenchmarks (std::time::Instant)..."
echo "--- policy_timing (n=10,000 decisions, p50/p95/p99/max us) ---"
cargo test -j1 --release -p wardline-policy --test timing -- --nocapture

echo "--- audit_throughput (single-append & batch group-commit events/sec) ---"
cargo test -j1 --release -p wardline-log --test throughput -- --nocapture

echo "--- guard_rss (idle guard resident set size) ---"
cargo test -j1 --release -p wardline-guard --test memory_rss -- --nocapture

echo ""
echo "[3/3] Measuring prebuilt --release CLI binary latency percentiles..."
"$WARDLINE_BIN" doctor --json >/dev/null
measure_cmd "cli_doctor_json" "$WARDLINE_BIN" doctor --json
measure_cmd "cli_policy_validate_json" "$WARDLINE_BIN" policy validate schemas/wardline.v1.toml --json
measure_cmd "cli_demo_json" "$WARDLINE_BIN" demo --json

BENCH_TMP="$(mktemp -d)"
trap 'rm -rf "$BENCH_TMP"' EXIT
BENCH_WS="${BENCH_TMP}/ws"
BENCH_STATE="${BENCH_TMP}/state"
BENCH_POLICY="${BENCH_TMP}/bench_l1.toml"
mkdir -p "$BENCH_WS" "$BENCH_STATE"
cat >"$BENCH_POLICY" <<'EOF'
version = 1
name = "bench-l1"

[architecture]
mode = "strict_native"

[execution]
isolation = "L1"
deny_scripts = true
deny_lolbins = true
timeout_ms = 5000
max_memory_mb = 256
max_processes = 8
cpu_rate_percent = 80

[filesystem]
workspace_read = ["."]
workspace_write = []

[network]
egress_mode = "blocked"
EOF

if [ -x /bin/true ]; then
    TRUE_BIN="/bin/true"
elif [ -x /usr/bin/true ]; then
    TRUE_BIN="/usr/bin/true"
else
    TRUE_BIN="$(command -v true)"
fi

measure_cmd "cli_run_l1_ms" "$WARDLINE_BIN" run --policy "$BENCH_POLICY" --base-dir "$BENCH_WS" --state-dir "$BENCH_STATE" --isolation l1 --json "$TRUE_BIN"
