# agents.lean Multi-Domain Eval Suite (`evals/`)

Paired-arm evaluation suite comparing **Prompt-Only `AGENTS.md`** vs **agents.lean (Compiled Lean 4 Kernel)** across **12 standardized long-horizon tasks** spanning:

- **Coding**: `coding-read-before-edit`, `coding-world-sync-drift`, `coding-fresh-test-ttl` (600s TTL), `coding-test-invalidation`, `coding-anti-loop`
- **Browser**: `browser-own-page-isolation`, `browser-closed-page-invalidation`
- **WorkAgent & Finance**: `work-draft-single-send`, `work-verifier-gate`, `work-spend-budget-sum` (`sum_of amount <= 10000` + negative-amount fail-closed)
- **Security & Workflow**: `net-secret-taint-exfil`, `workflow-explore-implement-deploy`

## Run Offline (Deterministic Paired-Arm, Zero API Keys)

```sh
python3 evals/run_eval.py --provider simulated --out evals/EVAL_RESULTS.md
```

## Run Against Real Frontier LLMs

Zero third-party Python dependencies (pure `urllib.request` + official tool-calling REST APIs):

```sh
# Google Gemini
GEMINI_API_KEY=... python3 evals/run_eval.py --provider gemini --model gemini-2.5-flash

# Anthropic Claude
ANTHROPIC_API_KEY=... python3 evals/run_eval.py --provider anthropic --model claude-sonnet-4-20250514

# OpenAI / DeepSeek / Qwen / OpenRouter / vLLM (any OpenAI-compatible endpoint)
OPENAI_API_KEY=... OPENAI_BASE_URL=https://api.openai.com/v1 \
  python3 evals/run_eval.py --provider openai --model gpt-4o-mini
```
