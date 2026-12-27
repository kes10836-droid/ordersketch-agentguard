# OrderSketch AgentGuard v0.3.0

A local, deterministic tool-call sequence regression gate for AI-agent CI. No LLM calls, no raw arguments or PII leaving your runner, and **no black-box binaries** — the full C++20 engine (`native/ordersketch_native.cpp`) is open-source and compiled locally via `pip install .` on Linux and macOS.

**Dual License:** Open-source under **AGPL-3.0-or-later** for auditing, research, and compliant deployments; **Commercial License** available for closed-source SaaS, OEM embedding, and enterprise compliance (`COMMERCIAL_LICENSE.md`).

## Highlights

- **Open-source C++20 engine (`native/ordersketch_native.cpp`)**: fully auditable, zero external dependencies, compiled from source on Linux, macOS (Intel & Apple Silicon), and Windows.
- **Standard `pip install .` package**: installs the `ordersketch-agentguard` CLI and `ordersketch_client` module via `pyproject.toml` + `setup.py`.
- **Built-in OTLP JSON & Langfuse JSON adapters**: ingest standard OpenTelemetry OTLP/HTTP JSON (`resourceSpans -> scopeSpans -> spans`), Langfuse trace/observation JSON exports, or flat JSONL directly (`--format auto|otel_jsonl|otlp_json|langfuse_json`) with identical fail-closed timestamp and zero-signal guarantees.
- **Hard trace policies (`policy.json`)**: a single explicit prerequisite violation blocks the whole batch regardless of alert budget, batch size, or exemplar limit.
- **Separate statistical drift gate**: scale-invariant Depth-2 precedence (`P2(a < b)`) and retry-burst detection, optional adaptive Depth-3 for supported exact count/pair-count collisions, and clean-only empirical quantile calibration.
- **Cross-platform CI**: verified across `ubuntu-latest` and `macos-latest` (Python 3.11 & 3.12) with 32 unit, adapter, and exhaustive native oracle tests.

## Install and smoke test (Linux & macOS)

Requires Python 3.10+ and a C++20 compiler (`g++` on Linux, Xcode Command Line Tools `clang++` on macOS):

    python -m pip install .
    ordersketch-agentguard demo
    python -W error -m unittest discover -s tests -v

## Quick start (3 commands)

Generate synthetic demo traces (or point directly at your OTLP JSON / Langfuse JSON / flat JSONL export):

    python examples/make_demo_traces.py --out demo_data

1. Fit baseline on trusted known-good traces:

    ordersketch-agentguard baseline --input demo_data/baseline.jsonl --tools auth_email,auth_zip,verify,refund --policy examples/policy.json --out demo_data/baseline.json

2. Calibrate statistical threshold on independent clean traces (at least 20):

    ordersketch-agentguard calibrate --baseline demo_data/baseline.json --clean demo_data/clean_calibration.jsonl --target-fpr 0.059 --out demo_data/calibrated.json

3. Gate PR candidate traces (`0` = PASS, `1` = gate FAIL, `2` = invalid input/config):

    ordersketch-agentguard check --baseline demo_data/calibrated.json --candidate demo_data/clean_candidate.jsonl --json-report clean_report.json
    ordersketch-agentguard check --baseline demo_data/calibrated.json --candidate demo_data/bad_candidate.jsonl --report drift.md --json-report drift.json

### Using OTLP JSON or Langfuse JSON directly

Auto-detection is enabled by default (`--format auto`), or specify `--format otlp_json` / `--format langfuse_json`:

    ordersketch-agentguard baseline --input otlp_export.json --format otlp_json --tools auth_email,verify,refund --policy examples/policy.json --out baseline.json
    ordersketch-agentguard check --baseline baseline.json --candidate langfuse_export.json --format langfuse_json

## Evaluation & honest limits

See `BENCHMARK.md` for the full reproducible regression audit on tau-bench (264 test trajectories):
- With explicit policy + calibrated Depth-2/adaptive mode: **93.94% accuracy**, **92.42% balanced accuracy**, **95.45% recall**, **10.61% test FPR**, **~10.5 ms** median runtime.
- Generic statistical mode under ~5.9% validation FPR cap: **63.64% recall** (~10.3 ms) vs Levenshtein 29.8%, Bigrams 23.2%, AgentDiff TDI 15.7% (45x slower).
- Adaptive Depth-3 is verified on constructed collisions (`ABBA`/`BAAB`, `ABAAB`/`AABBA`) and has not yet demonstrated a gain on the controlled tau-bench retail set. No general task-failure detection claim is made.

## Licensing & commercial pilots

- **Open source:** `AGPL-3.0-or-later` (`LICENSE`).
- **Commercial / OEM / non-AGPL enterprise license:** see `COMMERCIAL_LICENSE.md`.
- **Contact:** Oleksandr Kiselov (`kes10836@gmail.com`).
