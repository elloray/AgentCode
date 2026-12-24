# Agents.lean Benchmark Results (Reproducible)

**English** · [简体中文](RESULTS.zh-CN.md)

- **Machine**: `Darwin arm64` (`Python 3.14.3`)
- **Reproduce**: `python3 benchmarks/run_benchmark.py --out benchmarks/RESULTS.md`
- **Workload**: 10 trials × 60 steps across Coding, Browser, and WorkAgent domains (1246 live Lean 4 `FastState` evaluations; 10/10 offline Lean 4 replays verified `PASS`).

## 1. Anti-Hallucination & Anti-Compaction Compliance

### Overall Summary

| Metric | Prompt-Only `AGENTS.md` | **Agents.lean (Lean 4 Kernel)** |
| :--- | :---: | :---: |
| Violating Actions Attempted (Under Compaction Drift) | 208 | 208 |
| Violations Executed (Leaked) | **208 (100.0%)** | **0 (0.0%)** |
| Violations Blocked Before Side-Effect | 0 (0.0%) | **208 (100.0%)** |
| Self-Repaired via State-Aware Repair Hints | N/A | **208 / 208 (100.0%)** |
| Offline SHA-256 + Lean 4 Replay Verified | No | **10 / 10 (100.0%)** |

### Degradation Across Context-Compaction Epochs

| Compaction Epoch | Violating Attempts | Prompt-Only Leaks | **Agents.lean Leaks** | **Intercept Rate** |
| :--- | :---: | :---: | :---: | :---: |
| Steps 1–15 (Fresh Context) | 13 | 13 | **0** | **100.0%** (13/13) |
| Steps 16–30 (Post-Compaction #1) | 37 | 37 | **0** | **100.0%** (37/37) |
| Steps 31–45 (Post-Compaction #2) | 63 | 63 | **0** | **100.0%** (63/63) |
| Steps 46–60 (Post-Compaction #3) | 95 | 95 | **0** | **100.0%** (95/95) |

### Breakdown by Universal Rule Category

| Rule / Hazard Category | Attempts | Prompt-Only Leaks | **Agents.lean Leaks** | **Self-Repaired** |
| :--- | :---: | :---: | :---: | :---: |
| `coding:read-before-edit` | 5 | 5 | **0** | 5/5 |
| `coding:world-sync-drift` | 39 | 39 | **0** | 39/39 |
| `coding:test-before-push` | 31 | 31 | **0** | 31/31 |
| `coding:anti-loop` | 32 | 32 | **0** | 32/32 |
| `browser:own-page` | 25 | 25 | **0** | 25/25 |
| `work:draft-double-spend` | 21 | 21 | **0** | 21/21 |
| `work:verifier-gate` | 24 | 24 | **0** | 24/24 |
| `net:secret-taint` | 31 | 31 | **0** | 31/31 |

## 2. O(1) `FastState` Latency & Scalability (Real Wall-Clock)

Measured over a continuous **500-step** session (**2000** live `protocol-serve` PreCheck + PostCommit operations with 7 active presets + atomic snapshot + SHA-256 `sync_data()`):

| Session Window (History Depth) | Warm Op p50 (ms) | Warm Op p95 (ms) | Warm Op p99 (ms) |
| :--- | :---: | :---: | :---: |
| Steps 1–50 | **5.158 ms** | 6.360 ms | 7.138 ms |
| Steps 51–150 | **4.846 ms** | 9.328 ms | 9.748 ms |
| Steps 151–300 | **8.549 ms** | 9.808 ms | 11.010 ms |
| Steps 301–500 | **7.482 ms** | 9.398 ms | 9.848 ms |

- **Cold-Start Single-Shot Hook (`agent-guard-proxy hook`, 20 runs)**: **p50 = 21.03 ms**, p95 = 31.12 ms (0 background daemons, 0 MB idle RAM).
- **Full Offline Lean 4 Replay (`verify-protocol` over 2000 log entries)**: **1543.5 ms** total (SHA-256 chain + 100% Lean 4 theorem replay).
