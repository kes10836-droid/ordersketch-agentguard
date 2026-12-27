# OrderSketch AgentGuard

**Zero-LLM, Zero-PII Tool-Call Order Drift & CI Regression Gate for AI Agents.**

Catch silent tool-order regressions (e.g. `execute_refund` firing before `verify_policy`) and retry/loop storms after prompt or model updates — in milliseconds, 100% locally inside your CI runner or VPC.

## Why OrderSketch AgentGuard?
- **Zero LLM inference cost:** deterministic native C++20 engine (`~30M events/sec`, `1.6–6.5 KB` state).
- **Zero PII leaves your infra:** consumes OpenTelemetry GenAI (`execute_tool`) spans locally.
- **Scale-invariant:** a 4x–10x traffic spike with unchanged tool order triggers **0 false alerts**.
- **64%–99% LLM-Judge cost reduction:** flags only drifted `trace_id` exemplars for downstream LLM judges (LangSmith, Langfuse, Braintrust).

## Benchmark (500–2,000 Noisy OTel Agent Traces)
- **4x Traffic Spike + 25 Shuffled Helper Tools:** `0.0%` false positives (`92.1 ms`, vs `100%` FP for strict trajectory match).
- **Adjacent, Noisy Distant & Depth-3 Interleaving Swaps:** `100.0%` detection (`~36 ms`, vs `0.0%` for unordered match, path convergence & raw bigrams).
- **4x Retry/Loop Storms:** `100.0%` detection (`35.6 ms`).

## Quickstart (30 seconds)
```bash
pip install numpy
python3 ordersketch_client.py demo
```

## Licensing & Commercial Pilots
- Thin Python client, OTel parser, and GitHub Actions workflow: **MIT License**.
- Compiled native engine (`libordersketch.so`): **Proprietary / Evaluation Binary** (free for local evaluation and CI prototyping).
- For production Enterprise/OEM licensing or custom ClickHouse/OTel Collector builds, contact **Oleksandr Kiselov** (`kes10836@gmail.com`).
