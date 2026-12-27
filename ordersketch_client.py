#!/usr/bin/env python3
"""
OrderSketch AgentGuard — Thin Public Python Client (MIT License)
Zero-LLM, Zero-PII AI-Agent Tool-Call Order Drift & CI Regression Gate.

Delegates all order-signature computation to the compiled native engine
(`libordersketch.so`). Runs 100% locally inside your CI runner or VPC —
no prompts, no tool arguments, and no traces ever leave your infrastructure.

CLI Usage:
  python3 ordersketch_client.py demo
  python3 ordersketch_client.py baseline --input traces_v1.jsonl --tools auth,verify,refund --out baseline_v1.json
  python3 ordersketch_client.py check --baseline baseline_v1.json --candidate traces_v2.jsonl --report pr_comment.md
"""

from __future__ import annotations
import argparse
import ctypes
import json
import math
import random
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union
import numpy as np


# ---------------------------------------------------------------------------
# Compiled Native Engine Loader (libordersketch.so)
# ---------------------------------------------------------------------------
def _load_engine() -> ctypes.CDLL:
    candidates = [
        Path(__file__).resolve().parent / "libordersketch.so",
        Path.cwd() / "libordersketch.so",
    ]
    for p in candidates:
        if p.exists():
            lib = ctypes.CDLL(str(p))
            u64p = ctypes.POINTER(ctypes.c_uint64)
            i32p = ctypes.POINTER(ctypes.c_int32)
            f64p = ctypes.POINTER(ctypes.c_double)
            u8p = ctypes.POINTER(ctypes.c_uint8)

            lib.os_update_batch_i32.argtypes = [
                ctypes.c_int, ctypes.c_int, u64p, u64p, u64p, i32p, ctypes.c_size_t
            ]
            lib.os_update_batch_i32.restype = None

            lib.os_precedence_matrix.argtypes = [
                ctypes.c_int, u64p, u64p, f64p, u8p, ctypes.c_uint64
            ]
            lib.os_precedence_matrix.restype = None
            return lib
    raise FileNotFoundError(
        "Compiled OrderSketch native engine (libordersketch.so) not found. "
        "Place libordersketch.so alongside ordersketch_client.py."
    )


_ENGINE = _load_engine()
_U64P = ctypes.POINTER(ctypes.c_uint64)
_I32P = ctypes.POINTER(ctypes.c_int32)
_F64P = ctypes.POINTER(ctypes.c_double)
_U8P = ctypes.POINTER(ctypes.c_uint8)
_NULL_U64P = ctypes.cast(0, _U64P)


class VocabularyMapper:
    """Maps critical tool names to exact integer IDs [0..K-2] and routes
    background/helper tools to a single __OTHER__ bucket (K-1).
    """

    def __init__(self, critical_tools: Sequence[str], other_label: str = "__OTHER__"):
        seen = set()
        self.labels: List[str] = []
        for t in critical_tools:
            if t not in seen:
                seen.add(t)
                self.labels.append(str(t))
        self.other_id = len(self.labels)
        self.labels.append(other_label)
        self.mapping: Dict[str, int] = {lbl: i for i, lbl in enumerate(self.labels)}

    @property
    def num_types(self) -> int:
        return len(self.labels)

    def encode_batch(self, events: Iterable[str]) -> np.ndarray:
        m = self.mapping
        oid = self.other_id
        return np.fromiter((m.get(str(e), oid) for e in events), dtype=np.int32)


def _compute_trace_signature(ids: np.ndarray, K: int, depth: int = 3) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    n1 = np.zeros(K, dtype=np.uint64)
    n2 = np.zeros((K, K), dtype=np.uint64)
    n3 = np.zeros((K, K, K), dtype=np.uint64) if depth == 3 else None
    if ids.size > 0:
        arr = np.ascontiguousarray(ids, dtype=np.int32)
        _ENGINE.os_update_batch_i32(
            K, depth,
            n1.ctypes.data_as(_U64P),
            n2.ctypes.data_as(_U64P),
            n3.ctypes.data_as(_U64P) if depth == 3 else _NULL_U64P,
            arr.ctypes.data_as(_I32P),
            arr.size,
        )
    P = np.zeros((K, K), dtype=np.float64)
    valid = np.zeros((K, K), dtype=np.uint8)
    _ENGINE.os_precedence_matrix(
        K,
        n1.ctypes.data_as(_U64P),
        n2.ctypes.data_as(_U64P),
        P.ctypes.data_as(_F64P),
        valid.ctypes.data_as(_U8P),
        1,
    )
    return n1, P, valid.astype(bool)


# ---------------------------------------------------------------------------
# OpenTelemetry GenAI (`execute_tool`) Span Parser
# ---------------------------------------------------------------------------
def parse_otel_jsonl(path: Union[str, Path]) -> Dict[str, List[str]]:
    grouped: Dict[str, List[Tuple[int, str]]] = defaultdict(list)
    with Path(path).open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            span = json.loads(line)
            attrs = span.get("attributes", {})
            op = attrs.get("gen_ai.operation.name", span.get("name", ""))
            if op != "execute_tool" and "gen_ai.tool.name" not in attrs:
                continue
            tool = attrs.get("gen_ai.tool.name") or span.get("tool_name")
            if not tool:
                continue
            grouped[str(span["trace_id"])].append((int(span.get("start_time_unix_nano", 0)), str(tool)))
    out: Dict[str, List[str]] = {}
    for tid, items in grouped.items():
        items.sort(key=lambda x: x[0])
        out[tid] = [t for _, t in items]
    return out


class AgentGuardClient:
    """Thin client wrapper calling the compiled OrderSketch native engine."""

    def __init__(self, critical_tools: Sequence[str], depth: int = 3):
        self.mapper = VocabularyMapper(critical_tools)
        self.depth = int(depth)
        self.baseline: Optional[Dict[str, Any]] = None

    def fit_baseline(self, traces: Dict[str, List[str]], version: str = "v1") -> Dict[str, Any]:
        K = self.mapper.num_types
        p_sum = np.zeros((K, K), dtype=np.float64)
        p_sq = np.zeros((K, K), dtype=np.float64)
        p_cnt = np.zeros((K, K), dtype=np.int64)
        c_sum = np.zeros(K, dtype=np.float64)
        c_sq = np.zeros(K, dtype=np.float64)

        n_tr = 0
        for seq in traces.values():
            n1, P, valid = _compute_trace_signature(self.mapper.encode_batch(seq), K, self.depth)
            n_tr += 1
            cf = n1.astype(np.float64)
            c_sum += cf
            c_sq += cf * cf
            p_sum[valid] += P[valid]
            p_sq[valid] += P[valid] * P[valid]
            p_cnt[valid] += 1

        if n_tr == 0:
            raise ValueError("Empty trace set.")

        p_mean = np.zeros((K, K), dtype=np.float64)
        p_std = np.zeros((K, K), dtype=np.float64)
        has = p_cnt > 0
        p_mean[has] = p_sum[has] / p_cnt[has]
        p_std[has] = np.sqrt(np.maximum(0.0, (p_sq[has] / p_cnt[has]) - p_mean[has] ** 2))
        c_mean = c_sum / n_tr
        c_std = np.sqrt(np.maximum(0.0, (c_sq / n_tr) - c_mean ** 2))

        self.baseline = {
            "version": version,
            "num_traces": n_tr,
            "depth": self.depth,
            "labels": self.mapper.labels,
            "other_id": self.mapper.other_id,
            "pair_mean": p_mean.tolist(),
            "pair_std": p_std.tolist(),
            "pair_support": p_cnt.tolist(),
            "call_mean": c_mean.tolist(),
            "call_std": c_std.tolist(),
        }
        return self.baseline

    def save_baseline(self, path: Union[str, Path]) -> None:
        if self.baseline is None:
            raise RuntimeError("No baseline fitted.")
        Path(path).write_text(json.dumps(self.baseline, indent=2), encoding="utf-8")

    @classmethod
    def load_baseline(cls, path: Union[str, Path]) -> "AgentGuardClient":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        oid = data["other_id"]
        crit = [l for i, l in enumerate(data["labels"]) if i != oid]
        g = cls(crit, depth=int(data.get("depth", 3)))
        g.baseline = data
        return g

    def evaluate(
        self,
        candidate_traces: Dict[str, List[str]],
        version: str = "v2",
        prob_threshold: float = 0.10,
        min_support: int = 10,
        loop_ratio: float = 1.35,
        max_exemplars: int = 3,
    ) -> Dict[str, Any]:
        if self.baseline is None:
            raise RuntimeError("Baseline not loaded.")
        t0 = time.perf_counter()
        b = self.baseline
        K = self.mapper.num_types
        labels = b["labels"]
        oid = b["other_id"]
        b_pm = np.array(b["pair_mean"], dtype=np.float64)
        b_ps = np.array(b["pair_std"], dtype=np.float64)
        b_sup = np.array(b["pair_support"], dtype=np.int64)
        b_cm = np.array(b["call_mean"], dtype=np.float64)
        b_cs = np.array(b["call_std"], dtype=np.float64)

        cp_sum = np.zeros((K, K), dtype=np.float64)
        cp_cnt = np.zeros((K, K), dtype=np.int64)
        cc_sum = np.zeros(K, dtype=np.float64)
        flagged: List[Dict[str, Any]] = []

        n_cand = 0
        for tid, seq in candidate_traces.items():
            n_cand += 1
            n1, P, valid = _compute_trace_signature(self.mapper.encode_batch(seq), K, self.depth)
            cc_sum += n1.astype(np.float64)
            cp_sum[valid] += P[valid]
            cp_cnt[valid] += 1

            reasons = []
            for i in range(K):
                if i == oid:
                    continue
                for j in range(i + 1, K):
                    if j == oid or not valid[i, j] or b_sup[i, j] < 5:
                        continue
                    if abs(P[i, j] - b_pm[i, j]) >= 0.50:
                        reasons.append(f"Order inversion: P('{labels[i]}' < '{labels[j]}')={P[i, j]:.2f} vs {b_pm[i, j]:.2f}")
                cnt = float(n1[i])
                z = (cnt - float(b_cm[i])) / max(float(b_cs[i]), 0.25)
                if cnt >= b_cm[i] + 2.0 and z >= 4.0:
                    reasons.append(f"Retry/loop spike: '{labels[i]}' called {int(cnt)}x (baseline {b_cm[i]:.2f}x)")
            if reasons:
                flagged.append({
                    "trace_id": tid,
                    "reasons": reasons,
                    "tool_sequence": [t for t in seq if t in self.mapper.mapping],
                })

        cm = np.zeros((K, K), dtype=np.float64)
        has = cp_cnt > 0
        cm[has] = cp_sum[has] / cp_cnt[has]
        c_call = cc_sum / max(n_cand, 1)

        order_drifts = []
        for i in range(K):
            if i == oid:
                continue
            for j in range(i + 1, K):
                if j == oid or b_sup[i, j] < min_support or cp_cnt[i, j] < min_support:
                    continue
                delta = float(cm[i, j] - b_pm[i, j])
                if abs(delta) >= prob_threshold:
                    order_drifts.append({
                        "pair": (labels[i], labels[j]),
                        "baseline_p": float(b_pm[i, j]),
                        "candidate_p": float(cm[i, j]),
                        "delta_p": delta,
                        "support": int(cp_cnt[i, j]),
                    })
        order_drifts.sort(key=lambda x: abs(x["delta_p"]), reverse=True)

        loop_drifts = []
        for i in range(K):
            if i == oid or b_cm[i] < 0.05:
                continue
            r = float(c_call[i] / b_cm[i])
            if r >= loop_ratio and (c_call[i] - b_cm[i]) >= 0.25:
                loop_drifts.append({"tool": labels[i], "baseline_calls": float(b_cm[i]), "candidate_calls": float(c_call[i]), "ratio": r})
        loop_drifts.sort(key=lambda x: x["ratio"], reverse=True)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        savings = 100.0 * (1.0 - len(flagged) / max(n_cand, 1))
        return {
            "status": "PASS" if (not order_drifts and not loop_drifts) else "FAIL",
            "baseline_version": b["version"],
            "candidate_version": version,
            "baseline_traces": b["num_traces"],
            "candidate_traces": n_cand,
            "elapsed_ms": elapsed_ms,
            "order_drifts": order_drifts,
            "loop_drifts": loop_drifts,
            "flagged_trace_count": len(flagged),
            "llm_judge_savings_pct": savings,
            "exemplars": flagged[:max_exemplars],
        }


def format_pr_report(res: Dict[str, Any]) -> str:
    hdr = "PASS" if res["status"] == "PASS" else "FAIL — ORDER DRIFT DETECTED"
    lines = [
        f"## OrderSketch AgentGuard CI Report: `{hdr}`",
        "",
        f"- **Comparison:** `{res['baseline_version']}` ({res['baseline_traces']} traces) vs `{res['candidate_version']}` ({res['candidate_traces']} traces)",
        f"- **Runtime:** `{res['elapsed_ms']:.1f} ms` (0 LLM calls, 100% local Zero-PII)",
        f"- **LLM-Judge Pre-Filter:** flagged `{res['flagged_trace_count']}/{res['candidate_traces']}` traces (**{res['llm_judge_savings_pct']:.1f}% LLM-judge cost reduction**)",
        "",
    ]
    if res["order_drifts"]:
        lines.append("### Tool-Order Precedence Regressions")
        lines.append("| Tool Pair | Baseline P(A < B) | Candidate P(A < B) | Delta | Support |")
        lines.append("| :--- | :---: | :---: | :---: | :---: |")
        for d in res["order_drifts"]:
            a, b = d["pair"]
            lines.append(f"| `{a}` -> `{b}` | `{d['baseline_p']:.3f}` | `{d['candidate_p']:.3f}` | `{d['delta_p']:+.3f}` | {d['support']} |")
        lines.append("")
    if res["loop_drifts"]:
        lines.append("### Tool Retry / Loop Inflation")
        for l in res["loop_drifts"]:
            lines.append(f"- `{l['tool']}`: `{l['baseline_calls']:.2f}` -> `{l['candidate_calls']:.2f}` calls/trace (**{l['ratio']:.2f}x**)")
        lines.append("")
    if res["exemplars"]:
        lines.append("### Captured Offending Trace Exemplars")
        for ex in res["exemplars"]:
            lines.append(f"- **`{ex['trace_id']}`**: `{' -> '.join(ex['tool_sequence'])}`")
            for r in ex["reasons"]:
                lines.append(f"  - {r}")
    return "\n".join(lines)


def _demo() -> None:
    tmp = Path("/tmp/ordersketch_thin_demo")
    tmp.mkdir(parents=True, exist_ok=True)
    rng = random.Random(42)
    noise = [f"helper_{i}" for i in range(25)]

    def _gen(p: Path, n: int, bug: float, loop: float):
        with p.open("w") as f:
            for i in range(n):
                tid = f"tr_{n}_{i:04d}"
                n1 = [noise[rng.randrange(25)] for _ in range(3)]
                fc = ["fetch_order"] * (4 if rng.random() < loop else 1)
                seq = (["auth_user"] + n1 + fc + ["execute_refund", "verify_policy", "send_email"]) if rng.random() < bug else (
                    ["auth_user"] + n1 + fc + ["verify_policy", "execute_refund", "send_email"]
                )
                for k, t in enumerate(seq):
                    f.write(json.dumps({"trace_id": tid, "start_time_unix_nano": i * 1000 + k, "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": t}}) + "\n")

    _gen(tmp / "v1.jsonl", 400, 0.0, 0.0)
    _gen(tmp / "v2_bug.jsonl", 400, 0.25, 0.12)
    g = AgentGuardClient(["auth_user", "fetch_order", "verify_policy", "execute_refund", "send_email"])
    g.fit_baseline(parse_otel_jsonl(tmp / "v1.jsonl"), "v1.0")
    res = g.evaluate(parse_otel_jsonl(tmp / "v2_bug.jsonl"), "v2.0")
    assert res["status"] == "FAIL" and res["order_drifts"][0]["pair"] == ("verify_policy", "execute_refund")
    print(format_pr_report(res))
    print("\n[PASS] Thin public client + stripped binary engine verified!")


def main() -> None:
    ap = argparse.ArgumentParser(description="OrderSketch AgentGuard Thin Client")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    pb = sub.add_parser("baseline")
    pb.add_argument("--input", required=True)
    pb.add_argument("--tools", required=True)
    pb.add_argument("--version", default="v1")
    pb.add_argument("--out", required=True)
    pc = sub.add_parser("check")
    pc.add_argument("--baseline", required=True)
    pc.add_argument("--candidate", required=True)
    pc.add_argument("--version", default="candidate")
    pc.add_argument("--prob-threshold", type=float, default=0.10)
    pc.add_argument("--report", default="")
    args = ap.parse_args()
    if args.cmd == "demo":
        _demo()
    elif args.cmd == "baseline":
        g = AgentGuardClient([x.strip() for x in args.tools.split(",") if x.strip()])
        g.fit_baseline(parse_otel_jsonl(args.input), args.version)
        g.save_baseline(args.out)
    elif args.cmd == "check":
        g = AgentGuardClient.load_baseline(args.baseline)
        res = g.evaluate(parse_otel_jsonl(args.candidate), args.version, prob_threshold=args.prob_threshold)
        md = format_pr_report(res)
        print(md)
        if args.report:
            Path(args.report).write_text(md, encoding="utf-8")
        sys.exit(0 if res["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
