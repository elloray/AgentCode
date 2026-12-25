# Agents.lean Benchmark Results (Reproducible)

> Scenarios and retries are scripted. Replay measures consistency of recorded decisions. See [host acceptance](../docs/acceptance.zh-CN.md).

**English** · [简体中文](RESULTS.zh-CN.md)

- **Machine**: `Darwin arm64` (`Python 3.14.3`)
- **Reproduce**: `python3 benchmarks/run_benchmark.py --out benchmarks/RESULTS.md --out-zh benchmarks/RESULTS.zh-CN.md`
- **Workload**: 10 trials × 60 steps across Coding, Browser, and WorkAgent domains (1288 pre-check requests; 10/10 offline Lean 4 replays verified `PASS`).

## 1. Anti-Hallucination & Anti-Compaction Compliance

### Overall Summary

| Metric | Prompt-Only `AGENTS.md` | **Agents.lean (Lean 4 Kernel)** |
| :--- | :---: | :---: |
| Violating Actions Attempted (Under Compaction Drift) | 208 | 208 |
| Violations Executed (Leaked) | **208 (100.0%)** | **0 (0.0%)** |
| Violations Blocked Before Side-Effect | 0 (0.0%) | **208 (100.0%)** |
| Repaired by scripted retries | N/A | **156 / 208 (75.0%)** |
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
| `work:draft-double-spend` | 21 | 21 | **0** | 0/21 |
| `work:verifier-gate` | 24 | 24 | **0** | 24/24 |
| `net:secret-taint` | 31 | 31 | **0** | 0/31 |

Only successful retries count as repairs. Abandoned actions and duplicate sends stay blocked.

## 2. `FastState` Latency & Scalability (Real Wall-Clock)

Measured over a continuous **500-step** session (**2000** live `protocol-serve` PreCheck + PostCommit operations with the benchmark policy, atomic snapshots and durable logs). Each sample averages four operations within one step. Warm-up is excluded.

| Session Window (History Depth) | Step mean p50 (ms/op) | Step mean p95 (ms/op) | Step mean p99 (ms/op) |
| :--- | :---: | :---: | :---: |
| Steps 1–50 | **16.288 ms** | 19.264 ms | 28.368 ms |
| Steps 51–150 | **15.612 ms** | 18.362 ms | 18.609 ms |
| Steps 151–300 | **17.010 ms** | 19.420 ms | 20.814 ms |
| Steps 301–500 | **17.658 ms** | 19.624 ms | 20.200 ms |

- **Cold-Start Single-Shot Hook (`agent-guard-proxy hook`, 20 runs)**: **p50 = 46.63 ms**, p95 = 50.98 ms.
- **Full Offline Lean 4 Replay (`verify` over 2000 timed operations plus initialization)**: **4773.7 ms** total (SHA-256 chain and recorded decision replay).
