# v0.3 local regression audit — 2026-12-27

## Protocol
Same frozen tau-bench GPT-4o retail tool-name-only traces and 22 task-metadata routing groups as the v0.1/v0.2 audit. 460 original runs; 142 successful training runs from trials 0/1. Validation trial 2: 68 clean and 204 constructed perturbations. Test trial 3: 66 clean, 66 late identification, 66 removed identification, 66 retry bursts (264 total). Reference cap: 16 per group. Both calibration and model fitting exclude test-trial data. However these test data were already examined during prior version audits, so this is **regression**, not a fresh independent blind evaluation. The edits are controlled perturbations of genuine trajectories, not recorded real security incidents.

Clean-only pooled calibration uses 4/68 validation FPR cap (5.88%), with conservative threshold floor 1. No test labels used to tune thresholds. Actual test FPR may exceed calibration cap. Reported accuracy is per-trace flags, not aggregate CI outcomes. Explicit domain policy is a separate known rule: a matching user-identification call must precede protected tool names. It matches the type of edits in this benchmark, so it is not a fair proof of generic statistical superiority or genuine authorization security.

## Per-trace results, locked thresholds

| Mode | Accuracy | Balanced accuracy | Recall | Test FPR | D3 native evaluations |
|---|---:|---:|---:|---:|---:|
| v0.1 generic (prior repeat) | 70.08% | 76.52% | 63.64% | 10.61% | 0 |
| v0.2 generic D2 (previous calibrated) | 70.45% | 76.26% | 64.65% | 12.12% | 0 |
| v0.3 generic D2 | 70.08% | 76.52% | 63.64% | 10.61% | 0 |
| v0.3 generic adaptive | 70.08% | 76.52% | 63.64% | 10.61% | 0 |
| v0.3 generic full D3 | 57.20% | 70.45% | 43.94% | 3.03% | 264 |
| v0.3 D2 + explicit policy | 93.94% | 92.42% | 95.45% | 10.61% | 0 |
| v0.3 adaptive + explicit policy | 93.94% | 92.42% | 95.45% | 10.61% | 0 |
| v0.3 full D3 + explicit policy | 83.71% | 88.13% | 79.29% | 3.03% | 264 |

All v0.3 calibrated validation FPRs: 4/68. Generic D2 makes exactly the same 264 predictions as v0.1. With explicit policy: 66/66 late identification edits and 66/66 removed identification edits detected; 57/66 retry perturbations; 7/66 clean false alarms, 189/198 positives detected. The previous hand-coded domain auth+retry rule had 94.70% BAcc and 4.55% test FPR; it remains better on this constructed benchmark. Generic old comparison under the same validation cap: Levenshtein 59.60%, bigrams 57.83%, AgentDiff TDI 54.80% BAcc. Test FPRs differ, and a direct policy advantage is not mathematical novelty.

On the unedited 115 held-out real trajectories, outcome reward is not an order regression label; v0.3 generic D2 and policy D2 both achieve 47.90% BAcc. No general task-failure detection claim.

## Timing and whole-process RSS

Linux x86-64, Python 3.12.16, NumPy 2.3.5, OPENBLAS_NUM_THREADS=1. Full in-memory gate evaluation of grouped 264 traces; median of nine passes; no network or LLM. Prior comparators used same machine and frozen dataset, timings from previous repeat. Process peak RSS includes imports, baseline fitting, calibration and benchmark. These are not native-only throughput or production SLAs.

| Mode | Median time (ms) | Peak RSS (MiB) |
|---|---:|---:|
| v0.2 D2 | 24.46 | 25.59 |
| v0.2 D3 | 119.59 | 32.09 |
| v0.3 D2 generic | 10.25 | 25.52 |
| v0.3 adaptive generic | 11.14 | 25.66 |
| v0.3 full generic | 22.09 | 32.14 |
| v0.3 D2 + explicit policy | 10.70 | 25.89 |
| v0.3 adaptive + explicit policy | 10.54 | 25.91 |
| v0.3 full + explicit policy | 20.14 | 32.39 |
| Prior Levenshtein | 26.72 | 15.65 |
| Prior bigrams | 8.07 | 15.77 |
| Prior AgentDiff TDI | 472.41 | 45.21 |

## Regression and native checks
26 unit/integration tests passed. In particular:
- empty candidate / too few traces / zero critical signal / invalid data fail;
- one mandatory omission in 500 candidate traces fails even with statistical budget 100% and no exemplars;
- 20/20 deletions without explicit policy still fail by aggregate statistical presence drift;
- early target, missing second prerequisite, valid alternatives, normal and traffic expansion, report priority, calibration and reload, old schema rejection and CLI exit 0/1/2;
- adaptive D3 distinguishes ABBA/BAAB and ABAAB/AABBA, accepts both when both observed, skips rare/unmatched signatures and ignores background in the signature;
- independent native oracle enumerates every word of length 0..7 over a 3-symbol alphabet (3,280 words), testing all relevant pair/triple normalized probabilities and valid masks;
- actual CLI baseline -> calibration -> clean check PASS -> one-of-40 hard violation check FAIL exercised separately.
Native binary SHA-256: 25fab53340ec8a70e800f6fd49b1b7271a719ec654c3f8edef728e3e28d4a0f6 (identical to v0.2).

Adaptive mode did not find supported exact collisions on the controlled 264 rows (0/264 evaluated), so the mathematical representational advantage remained diagnostic only. No fresh external trace dataset or production pilot was available; Docker/CI deployment not executed here. Recommended: depth 2 with a trusted explicit policy; adaptive optional; full D3 experimental. Further improvement requires independently annotated order drift, not more tuning on this test.

## Reproduction
Run with normalized.json from the private repeat-audit archive, not a raw trace export:

    python benchmarks/repeat.py /path/to/normalized.json off none --out off_none.json
    python benchmarks/repeat.py /path/to/normalized.json off auth --out off_auth.json
    python benchmarks/repeat.py /path/to/normalized.json adaptive auth --out adaptive_auth.json

The benchmark uses only tool names, frozen labels and task IDs. The public release does not include trace datasets or per-trace metrics; the private audit archive includes them. The proprietary native source is not included in either release.
