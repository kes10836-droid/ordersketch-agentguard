# OrderSketch AgentGuard v0.3

A local, deterministic tool-call sequence regression gate for agent CI. No LLM calls. It keeps explicit policy checks separate from learned order/retry drift and supports optional third-order diagnostics.

**Evaluation release:** the public Python client is MIT-licensed. The supplied Linux x86-64 native evaluation binary is proprietary and unchanged from v0.2. See LICENSE and COMMERCIAL_LICENSE.md. No source for the native engine is included.

## What's new

- **Hard trace policies**: a single explicit prerequisite violation blocks the whole batch regardless of alert budget, batch size, or exemplar limit. Alternative prerequisites are supported. Empty input and individual zero-critical-signal traces are also blocking.
- **Separate statistical failure conditions**: normalized pair/retry scores, optional inferred co-occurrence scores, a configurable statistical alert-rate budget, and aggregate pair/presence/retry shifts. Learned co-occurrence is not an authentication policy. Batch drift blocks by default; it can be report-only.
- **Depth 2 by default**, with cached baseline arrays and one native depth-2 pass per trace. Optional adaptive depth 3 only evaluates sufficiently supported exact count/pair-count collisions with the trusted baseline. It compares against observed third-order profiles, not their average, so previously accepted variants do not create a third-order alert. Full depth 3 is experimental.
- **Clean-only calibration**: a separate trusted validation set can raise the statistical threshold to meet an empirical false-alert budget. Ties are handled conservatively. This never relaxes explicit policy and does not guarantee future FPR.
- **Input integrity**: malformed inputs, ambiguous tied timestamps for distinct tool names, insufficient candidate samples, and obsolete baseline schemas fail closed. Explicit data limits: 100,000 calls per trace; up to 511 critical tool types in depth 2, 63 in third-order modes.

## Install and smoke test

Linux x86-64 with Python 3.11+ and compatible glibc:

    python -m pip install -r requirements.txt
    python ordersketch_client.py demo
    python -m unittest discover -s tests -v

The supplied library is a Linux x86-64 ELF binary, not a Windows DLL or ARM build. Use a compatible Linux CI runner or x86-64 Linux container. Dockerfile is supplied; container build was not run in the audit environment.

## Configure a trusted policy

Example (see examples/policy.json):

    {
      "schema": 1,
      "rules": [
        {
          "id": "identify_before_refund",
          "targets": ["refund"],
          "before_any_of": ["auth_email", "auth_zip"]
        },
        {
          "id": "verify_before_refund",
          "targets": ["refund"],
          "before_any_of": ["verify"]
        }
      ]
    }

For each occurrence of a target, an earlier occurrence of at least one allowed prerequisite must exist in the same trace. Tool names are exact and must be in the critical vocabulary. A single offending trace is enough for nonzero exit status.

This enforces recorded **call ordering**, not actual authorization, tool success, argument validity, identity binding, expiration, revocation, or causal completion. It does not replace runtime authorization. Keep the gate, policy, vocabulary, trusted baseline and evaluation harness outside candidate-controlled files. Type/name-only telemetry can be deceptive; a trusted exporter and genuine evaluation traces are required. Do not use the gate as a security boundary against forged traces.

## Run the complete local walkthrough

Generate synthetic examples:

    python examples/make_demo_traces.py --out demo_data

Train on trusted baseline traces, not the PR candidate:

    python ordersketch_client.py baseline --input demo_data/baseline.jsonl --tools auth_email,auth_zip,verify,refund --policy examples/policy.json --out demo_data/baseline.json

Calibrate on independent known-good traces (at least 20; larger is better):

    python ordersketch_client.py calibrate --baseline demo_data/baseline.json --clean demo_data/clean_calibration.jsonl --target-fpr 0.059 --out demo_data/calibrated.json

Check candidate (the clean example exits 0; the bad example exits 1 because just one of 40 traces violates policy):

    python ordersketch_client.py check --baseline demo_data/calibrated.json --candidate demo_data/clean_candidate.jsonl --json-report clean_report.json
    python ordersketch_client.py check --baseline demo_data/calibrated.json --candidate demo_data/bad_candidate.jsonl --report drift.md --json-report drift.json

Exit codes: 0 PASS; 1 gate FAIL; 2 invalid input/configuration. Any nonzero exit is blocking in CI. The bundled GitHub workflow tests the package; for a consuming repo integrate the check command after a trusted evaluation step. Do not use candidate-controlled baseline or gate code. Configure the expected minimum number of trajectories with --min-traces; the gate cannot detect an omitted trace ID never delivered by the exporter without an independently verified manifest.

Check arguments:

- --max-stat-alert-rate 0.10: statistical alerts exceeding 10% block the batch. Explicit policy failures ignore this budget.
- --prob-threshold 0.10: minimum aggregate pair shift for batch drift; batch gate also has presence-drop and retry-shift checks.
- --batch-report-only: do not block on aggregate statistical shifts; hard violations and statistical trace-alert budget still block.
- --max-exemplars 5: bounded report detail, does not limit hard violation counting.

## Optional higher-order modes

At baseline creation add --depth3 adaptive or --depth3 full (default off).

Adaptive baseline stores canonical critical count/pair-count signatures and deduplicated third-order profiles only for reference signatures meeting --min-support (default 5). Candidate P3 is computed only in those exact buckets. A novel P3 profile is scored by distance to the nearest observed variant. Unmatched/under-supported signatures use D2 only. This is deliberately conservative and can miss novel interleavings. Full mode computes supported triple differences for every trace. Neither mode is a replacement for explicit policies. A new baseline must be fitted when changing modes or policies.

Baseline files may contain tool names and structured signatures; protect them as operational metadata. Reports expose trace IDs and tool names, but do not include raw prompts, arguments, results or raw tool sequences. No raw contents are sent by the client. No guarantee of anonymity is made.

## Input format and limitations

Flat JSONL, one span object per line:

    {"trace_id":"t1","start_time_unix_nano":1,"attributes":{"gen_ai.operation.name":"execute_tool","gen_ai.tool.name":"auth_email"}}

Sort by start timestamp within each trace; timestamps must be nonnegative integers or decimal strings. Distinct tool names sharing a timestamp are rejected as ambiguous. Non-tool spans retain their trace IDs (a trace with no critical tools fails). The parser is not a general OTLP protobuf or nested export reader. Use serial traces with reliable ordering; start order does not imply completion or causality. Export unique spans and provide truthful trace sets.

v0.2 baseline JSON is intentionally not accepted: refit from trusted baseline traces using v0.3. The CLI baseline includes policy and settings. For grouped workflows, the Python API includes calibrate_grouped, which controls the pooled validation false-alert budget, not each subgroup.

## Evaluation

See BENCHMARK.md for a reproducible regression analysis and its limitations. In the reused tau-bench retail control set the explicit policy catches all targeted late/removed identification events; the generic method remains at its previous accuracy. Adaptive D3 is verified on constructed collisions, not shown to improve the real-trace regression set. No general task-failure, commercial accuracy, cost savings or across-framework superiority is promised.

## Licensing & commercial pilots

- Public client and CI workflow: MIT.
- Native binary: proprietary evaluation license; production commercial use requires permission from the owner.
- Contact: Oleksandr Kiselov (kes10836@gmail.com).
