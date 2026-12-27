#!/usr/bin/env python3
"""OrderSketch AgentGuard v0.3 — deterministic local CI gate.

Explicit trace policies are hard failures. Statistical drift is a separate,
calibratable signal. Depth 2 is the default; depth 3 is optional. The native
evaluation binary and mathematical primitives are unchanged from v0.2.
"""
from __future__ import annotations
import argparse
import base64
from datetime import datetime, timezone
import math
from dataclasses import dataclass
import ctypes
import json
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
    import importlib.util
    here = Path(__file__).resolve().parent
    search_dirs = [here, here / "native", Path.cwd(), Path.cwd() / "native"]
    candidates: List[Path] = []
    spec = importlib.util.find_spec("_ordersketch_native")
    if spec is not None and spec.origin:
        candidates.append(Path(spec.origin))
    for d in search_dirs:
        if not d.exists():
            continue
        for pat in ("_ordersketch_native*.so", "_ordersketch_native*.dylib", "_ordersketch_native*.pyd"):
            candidates.extend(sorted(d.glob(pat)))
        for fixed in ("libordersketch.so", "libordersketch.dylib", "ordersketch.dll"):
            candidates.append(d / fixed)

    seen = set()
    for p in candidates:
        rp = p.resolve() if p.exists() else None
        if rp is None or rp in seen:
            continue
        seen.add(rp)
        lib = ctypes.CDLL(str(rp))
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

        lib.os_depth3_matrix.argtypes = [
            ctypes.c_int, u64p, u64p, f64p, u8p, ctypes.c_uint64
        ]
        lib.os_depth3_matrix.restype = None
        return lib
        
    raise FileNotFoundError(
        "Compiled OrderSketch C++20 native engine not found. "
       "Install with `python -m pip install .` (requires a C++20 compiler) or build native/ordersketch_native.cpp." 
    )


_ENGINE = _load_engine()
_U64P = ctypes.POINTER(ctypes.c_uint64)
_I32P = ctypes.POINTER(ctypes.c_int32)
_F64P = ctypes.POINTER(ctypes.c_double)
_U8P = ctypes.POINTER(ctypes.c_uint8)
_NULL_U64P = ctypes.cast(0, _U64P)


class VocabularyMapper:
    """Maps critical tool names to exact IDs [0..K-2] and routes background tools to __OTHER__."""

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


def _compute_trace_invariants(
    ids: np.ndarray, K: int, depth: int = 3, *, raw_pairs: bool = False
) -> tuple:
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

    P2 = np.zeros((K, K), dtype=np.float64)
    V2 = np.zeros((K, K), dtype=np.uint8)
    _ENGINE.os_precedence_matrix(
        K, n1.ctypes.data_as(_U64P), n2.ctypes.data_as(_U64P),
        P2.ctypes.data_as(_F64P), V2.ctypes.data_as(_U8P), 1,
    )

    P3: Optional[np.ndarray] = None
    V3: Optional[np.ndarray] = None
    if depth == 3:
        P3 = np.zeros((K, K, K), dtype=np.float64)
        V3_u8 = np.zeros((K, K, K), dtype=np.uint8)
        _ENGINE.os_depth3_matrix(
            K, n1.ctypes.data_as(_U64P), n3.ctypes.data_as(_U64P),
            P3.ctypes.data_as(_F64P), V3_u8.ctypes.data_as(_U8P), 1,
        )
        V3 = V3_u8.astype(bool)

    result = (n1, P2, V2.astype(bool), P3, V3)
    return (*result, n2) if raw_pairs else result


# -- Trusted input contract --
SCHEMA = "0.3-policy-calibrated"
MAX_DEPTH2_TYPES = 512  # includes the reserved OTHER bucket
MAX_DEPTH3_TYPES = 64   # bounded dense third-order allocation
MAX_TRACE_EVENTS = 100_000  # safely below uint64 third-order count overflow
OTHER = "__OTHER__"


def _finite_number(value, name, low=0.0, high=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number")
    if value < low or (high is not None and value > high):
        raise ValueError(f"{name} outside allowed range")
    return float(value)


def _integer(value, name, minimum=1):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def _names(items, name):
    if not isinstance(items, (tuple, list)) or not items or any(
        not isinstance(x, str) or not x or x != x.strip() or x == OTHER for x in items
    ):
        raise ValueError(f"{name} must contain nonempty, exact tool names (no {OTHER})")
    if len(set(items)) != len(items):
        raise ValueError(f"{name} has duplicate tool names")
    return list(items)


def validate_policy(policy, tools):
    """Exact name-only policy. Each target requires an earlier occurrence of
    ANY named predecessor. This cannot authenticate users or validate arguments."""
    if policy is None:
        return {"schema": 1, "rules": []}
    if not isinstance(policy, dict) or set(policy) != {"schema", "rules"} or type(policy["schema"]) is not int or policy["schema"] != 1 or not isinstance(policy["rules"], list):
        raise ValueError("Policy must have schema=1 and rules array")
    known = set(tools)
    names = set()
    out = []
    for r in policy["rules"]:
        if not isinstance(r, dict) or set(r) != {"id", "targets", "before_any_of"}:
            raise ValueError("Rule requires id, targets, before_any_of")
        rid = r["id"]
        if not isinstance(rid, str) or not rid.strip() or rid in names:
            raise ValueError("Policy rule IDs must be nonempty and unique")
        names.add(rid)
        targets = _names(r["targets"], "targets")
        required = _names(r["before_any_of"], "before_any_of")
        if set(targets) & set(required):
            raise ValueError(f"Rule {rid}: target and prerequisite overlap")
        if (set(targets) | set(required)) - known:
            raise ValueError(f"Rule {rid}: names must be in critical vocabulary")
        out.append({"id": rid, "targets": targets, "before_any_of": required})
    return {"schema": 1, "rules": out}


def parse_otel_jsonl(path: Union[str, Path]) -> Dict[str, List[str]]:
    """Flat span JSONL only. Retains trace IDs with no tool spans.
    Distinct tool names with tied start timestamps are ambiguous: reject.
    Start order is not completion order. Export trusted, serial traces."""
    grouped = defaultdict(list)
    with Path(path).open("r", encoding="utf-8") as f:
        for line_number, line in enumerate(f, 1):
            if not line.strip():
                continue
            span = json.loads(line)
            if not isinstance(span, dict) or not isinstance(span.get("trace_id"), str) or not span["trace_id"].strip():
                raise ValueError(f"Line {line_number}: valid trace_id required")
            tid = span["trace_id"]
            events = grouped[tid]
            attrs = span.get("attributes", {})
            if not isinstance(attrs, dict):
                raise ValueError(f"Line {line_number}: attributes must be an object")
            op = attrs.get("gen_ai.operation.name", span.get("name", ""))
            if op != "execute_tool" and "gen_ai.tool.name" not in attrs:
                continue
            tool = attrs.get("gen_ai.tool.name") or span.get("tool_name")
            if not isinstance(tool, str) or not tool.strip() or tool == OTHER:
                raise ValueError(f"Line {line_number}: tool name required")
            stamp = span.get("start_time_unix_nano")
            if type(stamp) is int:
                timestamp = stamp
            elif isinstance(stamp, str) and stamp.isascii() and stamp.isdigit():
                timestamp = int(stamp)
            else:
                raise ValueError(f"Line {line_number}: integer start_time_unix_nano required")
            if timestamp < 0:
                raise ValueError(f"Line {line_number}: negative timestamp")
            events.append((timestamp, tool))
    out = {}
    for tid, events in grouped.items():
        events.sort(key=lambda e: e[0])
        if any(a[0] == b[0] and a[1] != b[1] for a, b in zip(events, events[1:])):
            raise ValueError(f"Trace {tid}: tied timestamps for distinct tool names; order ambiguous")
        out[tid] = [tool for _, tool in events]
    return out


def _parse_timestamp_ns(value: Any, context: str) -> int:
    if type(value) is int:
        if value < 0:
            raise ValueError(f"{context}: negative timestamp")
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s:
            raise ValueError(f"{context}: empty timestamp")
        if s.isascii() and s.isdigit():
            return int(s)
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        try:
            dt = datetime.fromisoformat(iso)
        except ValueError as exc:
            raise ValueError(f"{context}: invalid timestamp {value!r}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ns = int(round(dt.timestamp() * 1_000_000_000))
        if ns < 0:
            raise ValueError(f"{context}: negative timestamp")
        return ns
    raise ValueError(f"{context}: timestamp must be nonnegative int or ISO-8601 string")


def _finalize_grouped_events(grouped: Dict[str, List[Tuple[int, str]]]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for tid, events in grouped.items():
        events.sort(key=lambda e: e[0])
        if any(a[0] == b[0] and a[1] != b[1] for a, b in zip(events, events[1:])):
            raise ValueError(f"Trace {tid}: tied timestamps for distinct tool names; order ambiguous")
        out[tid] = [tool for _, tool in events]
    return out


def _otlp_attr_map(raw_attrs: Any, context: str) -> Dict[str, Any]:
    if raw_attrs is None:
        return {}
    if isinstance(raw_attrs, dict):
        return raw_attrs
    if not isinstance(raw_attrs, list):
        raise ValueError(f"{context}: attributes must be a list or object")
    out: Dict[str, Any] = {}
    for item in raw_attrs:
        if not isinstance(item, dict) or not isinstance(item.get("key"), str):
            raise ValueError(f"{context}: malformed OTLP attribute entry")
        val = item.get("value", {})
        if isinstance(val, dict):
            for k in ("stringValue", "intValue", "boolValue", "doubleValue"):
                if k in val:
                    out[item["key"]] = val[k]
                    break
        else:
            out[item["key"]] = val
    return out


def parse_otlp_json(path: Union[str, Path]) -> Dict[str, List[str]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("resourceSpans"), list):
        raise ValueError("OTLP JSON must be an object with a resourceSpans array")
    grouped: Dict[str, List[Tuple[int, str]]] = defaultdict(list)
    idx = 0
    for rs in payload["resourceSpans"]:
        if not isinstance(rs, dict):
            raise ValueError("Malformed resourceSpans entry")
        scope_list = rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []
        if not isinstance(scope_list, list):
            raise ValueError("scopeSpans must be an array")
        for ss in scope_list:
            if not isinstance(ss, dict):
                raise ValueError("Malformed scopeSpans entry")
            spans = ss.get("spans", [])
            if not isinstance(spans, list):
                raise ValueError("spans must be an array")
            for span in spans:
                idx += 1
                if not isinstance(span, dict):
                    raise ValueError(f"Span {idx}: must be an object")
                tid = span.get("traceId") or span.get("trace_id")
                if not isinstance(tid, str) or not tid.strip():
                    raise ValueError(f"Span {idx}: valid traceId required")
                events = grouped[tid]
                attrs = _otlp_attr_map(span.get("attributes"), f"Span {idx}")
                op = attrs.get("gen_ai.operation.name", span.get("name", ""))
                if op != "execute_tool" and "gen_ai.tool.name" not in attrs:
                    continue
                tool = attrs.get("gen_ai.tool.name") or span.get("tool_name")
                if not isinstance(tool, str) or not tool.strip() or tool == OTHER:
                    raise ValueError(f"Span {idx}: tool name required")
                stamp = span.get("startTimeUnixNano", span.get("start_time_unix_nano"))
                ts = _parse_timestamp_ns(stamp, f"Span {idx}")
                events.append((ts, tool))
    return _finalize_grouped_events(grouped)


def parse_langfuse_json(path: Union[str, Path]) -> Dict[str, List[str]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(payload, dict) and isinstance(payload.get("data"), list):
        records = payload["data"]
    elif isinstance(payload, list):
        records = payload
    else:
        raise ValueError("Langfuse JSON must be an array or an object with a 'data' array")
    grouped: Dict[str, List[Tuple[int, str]]] = defaultdict(list)

    def _consume_obs(obs: Any, fallback_tid: Optional[str], ctx: str) -> None:
        if not isinstance(obs, dict):
            raise ValueError(f"{ctx}: observation must be an object")
        tid = obs.get("traceId") or obs.get("trace_id") or fallback_tid
        if not isinstance(tid, str) or not tid.strip():
            raise ValueError(f"{ctx}: valid traceId required")
        events = grouped[tid]
        meta = obs.get("metadata") or {}
        if not isinstance(meta, dict):
            raise ValueError(f"{ctx}: metadata must be an object")
        otype = str(obs.get("type", "")).upper()
        meta_tool = meta.get("gen_ai.tool.name") or meta.get("tool_name")
        is_tool = (otype == "TOOL") or (meta.get("gen_ai.operation.name") == "execute_tool") or (meta_tool is not None)
        if not is_tool:
            return
        tool = meta_tool or obs.get("name")
        if not isinstance(tool, str) or not tool.strip() or tool == OTHER:
            raise ValueError(f"{ctx}: tool name required")
        stamp = obs.get("startTime", obs.get("start_time_unix_nano", obs.get("timestamp")))
        ts = _parse_timestamp_ns(stamp, ctx)
        events.append((ts, tool))

    for i, rec in enumerate(records, 1):
        if not isinstance(rec, dict):
            raise ValueError(f"Record {i}: must be an object")
        if "observations" in rec:
            tid = rec.get("id") or rec.get("traceId") or rec.get("trace_id")
            if not isinstance(tid, str) or not tid.strip():
                raise ValueError(f"Trace record {i}: valid id required")
            _ = grouped[tid]
            obs_list = rec["observations"]
            if not isinstance(obs_list, list):
                raise ValueError(f"Trace {tid}: observations must be a list")
            for j, obs in enumerate(obs_list, 1):
                _consume_obs(obs, tid, f"Trace {tid} obs {j}")
        else:
            _consume_obs(rec, None, f"Observation {i}")
    return _finalize_grouped_events(grouped)


def parse_traces(path: Union[str, Path], fmt: str = "auto") -> Dict[str, List[str]]:
    if fmt == "otel_jsonl":
        return parse_otel_jsonl(path)
    if fmt == "otlp_json":
        return parse_otlp_json(path)
    if fmt == "langfuse_json":
        return parse_langfuse_json(path)
    if fmt != "auto":
        raise ValueError(f"Unsupported trace format: {fmt}")
    raw = Path(path).read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    if raw.startswith("["):
        return parse_langfuse_json(path)
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return parse_otel_jsonl(path)
    if isinstance(obj, dict):
        if "resourceSpans" in obj:
            return parse_otlp_json(path)
        if isinstance(obj.get("data"), list):
            return parse_langfuse_json(path)
        if "trace_id" in obj:
            return parse_otel_jsonl(path)
    raise ValueError("Unable to auto-detect trace format; pass --format otel_jsonl|otlp_json|langfuse_json")


def _trace_items(traces):
    if not isinstance(traces, dict):
        raise ValueError("Traces must be a dict of trace_id -> list of exact tool names")
    for tid, seq in traces.items():
        if not isinstance(tid, str) or not tid.strip():
            raise ValueError("Invalid trace ID")
        if not isinstance(seq, (list, tuple)) or any(not isinstance(x, str) or not x.strip() for x in seq):
            raise ValueError(f"Malformed sequence for trace {tid}")
        if len(seq)>MAX_TRACE_EVENTS:
            raise ValueError(f"Trace {tid} exceeds {MAX_TRACE_EVENTS} events")
        yield tid, seq


def _signature(n, raw, k):
    """Canonical injective byte key of exact counts and all pair counts;
    excludes background. Base64 is encoding, not a lossy hash or encryption."""
    counts=np.asarray(n[:k],dtype="<u8").tobytes()
    pairs=np.asarray(raw[:k,:k],dtype="<u8").tobytes()
    return base64.b64encode(counts+pairs).decode("ascii")


@dataclass(frozen=True)
class StatisticalConfig:
    pair_deviation: float = 0.50
    loop_z: float = 4.0
    triple_deviation: float = 0.30
    infer_prereq: bool = False
    prereq_rate: float = 0.90

    def __post_init__(self):
        for k in ("pair_deviation", "triple_deviation", "prereq_rate"):
            if _finite_number(getattr(self, k), k, 0.0, 1.0) == 0:
                raise ValueError(f"{k} must be positive")
        if _finite_number(self.loop_z, "loop_z") == 0:
            raise ValueError("loop_z must be positive")
        if type(self.infer_prereq) is not bool:
            raise ValueError("infer_prereq must be boolean")


class AgentGuardClient:
    """Modes: off (depth 2), adaptive (exact P1/P2 collision buckets), full.
    Explicit policy errors and zero-signal traces always fail; statistical
    trace alerts only affect CI via a separate configurable alert-rate budget."""
    def __init__(self, critical_tools, depth=2, *, depth3_mode=None, policy=None,
                 min_support=5, config=None):
        self.tools = _names(critical_tools, "critical_tools")
        if depth not in (2, 3):
            raise ValueError("depth must be 2 or 3")
        self.mode = depth3_mode or ("full" if depth == 3 else "off")
        if self.mode not in ("off", "adaptive", "full"):
            raise ValueError("depth3_mode must be off, adaptive, or full")
        self.depth = 2 if self.mode == "off" else 3
        self.mapper = VocabularyMapper(self.tools)
        limit = MAX_DEPTH2_TYPES if self.depth == 2 else MAX_DEPTH3_TYPES
        if self.mapper.num_types > limit:
            raise ValueError(f"Vocabulary exceeds {limit} types for mode {self.mode}")
        self.k = len(self.tools)
        self._toolset=set(self.tools)
        self.policy = validate_policy(policy, self.tools)
        self._rules = [(r["id"], set(r["targets"]), set(r["before_any_of"])) for r in self.policy["rules"]]
        self.min_support = _integer(min_support, "min_support")
        self.config = config if config is not None else StatisticalConfig()
        if not isinstance(self.config, StatisticalConfig):
            raise ValueError("config must be StatisticalConfig")
        self.baseline = None
        self._calibration = {"threshold": 1.0, "method": "default", "sample_count": 0}
        self._mask2 = np.triu(np.ones((self.k, self.k), dtype=bool), 1)

    def _hard(self, seq):
        seen = set()
        failures = []
        violated = set()
        for t in seq:
            for rid, targets, prerequisites in self._rules:
                if t in targets and not (seen & prerequisites) and (rid, t) not in violated:
                    failures.append({"kind": "POLICY", "rule_id": rid, "target": t,
                                     "reason": f"{rid}: {t} has no earlier allowed prerequisite"})
                    violated.add((rid, t))
            seen.add(t)
        if not (seen & self._toolset):
            failures.append({"kind": "ZERO_CRITICAL_SIGNAL", "reason": "No critical tool calls observed"})
        return failures

    def _features(self, seq, depth=2):
        ids = self.mapper.encode_batch(seq)
        n, p, v, p3, v3, raw = _compute_trace_invariants(ids, self.mapper.num_types, depth, raw_pairs=True)
        k = self.k
        return (n[:k], p[:k, :k], v[:k, :k],
                None if p3 is None else p3[:k, :k, :k],
                None if v3 is None else v3[:k, :k, :k], raw[:k, :k])

    def fit_baseline(self, traces, version="v1"):
        rows = list(_trace_items(traces))
        if len(rows) < self.min_support:
            raise ValueError(f"Need at least {self.min_support} trusted baseline traces")
        k = self.k
        counts = []
        ps = np.zeros((k,k))
        pc = np.zeros((k,k), dtype=np.int64)
        co = np.zeros((k,k), dtype=np.int64)
        if self.mode == "full":
            ts = np.zeros((k,k,k))
            tc = np.zeros((k,k,k), dtype=np.int64)
        # First pass at depth 2 for adaptive: only learn P3 on well-supported
        # exact count/pair buckets; never retain raw baseline traces in artifact.
        buckets = defaultdict(list)
        for tid, seq in rows:
            if self._hard(seq):
                raise ValueError(f"Trusted baseline trace {tid} violates data/policy contract")
            n,p,v,q,w,raw = self._features(seq, 3 if self.mode=="full" else 2)
            counts.append(n.astype(float))
            ps[v] += p[v]
            pc[v] += 1
            pres = (n>0).astype(np.int64)
            co += np.outer(pres,pres)
            if self.mode == "full":
                ts[w] += q[w]; tc[w] += 1
            elif self.mode == "adaptive":
                buckets[_signature(n,raw,k)].append(seq)
        cnt = np.array(counts)
        prs = np.diag(co)
        pm = np.divide(ps,pc,out=np.zeros_like(ps),where=pc>0)
        pr = np.divide(co,prs[None,:],out=np.zeros_like(ps),where=prs[None,:]>0)
        profiles = {}
        if self.mode == "adaptive":
            for sig, group in buckets.items():
                if len(group) < self.min_support:
                    continue
                unique = set()
                for seq in group:
                    _,_,_,q,w,_ = self._features(seq,3)
                    unique.add(tuple(q[w].tolist()))
                profiles[sig] = {"support":len(group),"profiles":[list(a) for a in sorted(unique)]}
        self.baseline = {
            "schema_version": SCHEMA, "version": str(version), "num_traces": len(rows),
            "tools": self.tools, "mode": self.mode, "policy": self.policy,
            "min_support": self.min_support, "statistical_config": vars(self.config),
            "pair_mean": pm.tolist(), "pair_support": pc.tolist(),
            "presence_rate": (prs/len(rows)).tolist(), "presence_count": prs.tolist(),
            "prereq_rate": pr.tolist(),
            "call_mean": cnt.mean(axis=0).tolist(), "call_std": cnt.std(axis=0).tolist(),
            "d3_mean": np.divide(ts,tc,out=np.zeros_like(ts),where=tc>0).tolist() if self.mode=="full" else None,
            "d3_support": tc.tolist() if self.mode=="full" else None,
            "adaptive_profiles": profiles,
            "calibration": {"threshold":1.0,"method":"default","sample_count":0},
        }
        self._load_arrays()
        return self.baseline

    def _load_arrays(self):
        b = self.baseline
        k = self.k
        num = _integer(b["num_traces"],"num_traces",self.min_support)
        self._arrays = {}
        specs = {"pair_mean":((k,k),1), "pair_support":((k,k),num),
                 "presence_rate":((k,),1), "presence_count":((k,),num),
                 "prereq_rate":((k,k),1), "call_mean":((k,),None), "call_std":((k,),None)}
        if self.mode=="full":
            specs.update({"d3_mean":((k,k,k),1),"d3_support":((k,k,k),num)})
        for name,(shape,high) in specs.items():
            val = np.asarray(b[name],dtype=float)
            if val.shape != shape or not np.isfinite(val).all() or (val<0).any() or (high is not None and (val>high+1e-12).any()):
                raise ValueError(f"Invalid baseline array {name}")
            self._arrays[name]=val
        self._profiles={}
        if not isinstance(b["adaptive_profiles"],dict):
            raise ValueError("Malformed adaptive profiles")
        if self.mode != "adaptive" and b["adaptive_profiles"]:
            raise ValueError("Adaptive profiles in non-adaptive baseline")
        for key,item in b["adaptive_profiles"].items():
            try:
                key_bytes=base64.b64decode(key,validate=True)
            except (ValueError,TypeError) as exc:
                raise ValueError("Malformed adaptive signature") from exc
            if len(key_bytes)!=8*(k+k*k) or base64.b64encode(key_bytes).decode("ascii")!=key:
                raise ValueError("Malformed adaptive signature")
            support=_integer(item["support"],"profile support",self.min_support)
            arr=np.asarray(item["profiles"],dtype=float)
            if support>num or arr.ndim!=2 or len(arr)==0 or len(arr)>support or arr.shape[1]>k**3 or not np.isfinite(arr).all() or (arr<0).any() or (arr>1+1e-12).any():
                raise ValueError("Invalid adaptive profile")
            self._profiles[key]=arr
        cal=b["calibration"]
        threshold=_finite_number(cal["threshold"],"calibration threshold")
        if threshold==0:
            raise ValueError("Statistical threshold must be positive")
        self._calibration=dict(cal)

    def save_baseline(self,path):
        self._require_baseline()
        Path(path).write_text(json.dumps(self.baseline,indent=2,allow_nan=False),encoding="utf-8")

    @classmethod
    def load_baseline(cls,path):
        b=json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(b,dict) or b.get("schema_version")!=SCHEMA:
            raise ValueError("Old or unknown baseline schema. Refit v0.3 using trusted traces and policy.")
        g=cls(b["tools"],depth3_mode=b["mode"],policy=b["policy"],
              min_support=b["min_support"],config=StatisticalConfig(**b["statistical_config"]))
        g.baseline=b
        g._load_arrays()
        return g

    def _require_baseline(self):
        if self.baseline is None:
            raise RuntimeError("Baseline not fitted")

    def _analyze(self, tid, seq):
        self._require_baseline()
        hard=self._hard(seq)
        n,p,v,q,w,raw=self._features(seq,3 if self.mode=="full" else 2)
        a=self._arrays;cfg=self.config
        valid=v & self._mask2 & (a["pair_support"]>=self.min_support)
        diff=np.abs(p-a["pair_mean"])
        pair_score=float(np.max(diff[valid],initial=0))/cfg.pair_deviation
        loop_valid=(n>=a["call_mean"]+2)
        z=(n.astype(float)-a["call_mean"])/np.maximum(a["call_std"],.25)
        loop_score=float(np.max(z[loop_valid],initial=0))/cfg.loop_z
        prereq_score=0.
        inferred=None
        if cfg.infer_prereq:
            pm=(n[:,None]==0)&(n[None,:]>0)&(a["presence_count"][None,:]>=self.min_support)
            pr=np.where(pm,a["prereq_rate"],0)
            prereq_score=float(np.max(pr,initial=0))/cfg.prereq_rate
            if prereq_score>0:
                i,j=np.unravel_index(np.argmax(pr),pr.shape)
                inferred=f"Learned co-occurrence only: {self.tools[i]} absent with {self.tools[j]}"
        triple_score=0.;d3_evaluated=False;d3_eligible=False
        # In adaptive mode, an exact collision with sufficient reference
        # support is a necessary trigger. Eligible scores remain identical
        # under calibration and evaluation, regardless of threshold.
        if self.mode=="full":
            tv=w & (a["d3_support"]>=self.min_support)
            triple_score=float(np.max(np.abs(q-a["d3_mean"])[tv],initial=0))/cfg.triple_deviation
            d3_evaluated=True;d3_eligible=bool(tv.any())
        elif self.mode=="adaptive":
            sig=_signature(n,raw,self.k)
            refs=self._profiles.get(sig)
            if refs is not None:
                d3_eligible=True
                # Always compute eligible D3 score to keep calibration and
                # scoring invariant under threshold changes.
                _,_,_,q,w,_=self._features(seq,3)
                profile=q[w]
                if refs.shape[1] != len(profile):
                    raise ValueError("Adaptive baseline profile dimensions do not match collision")
                if len(profile):
                    # Match nearest observed pattern, not the averaged cube.
                    triple_score=float(np.min(np.max(np.abs(refs-profile),axis=1)))/cfg.triple_deviation
                    d3_evaluated=True
        scores={"pair":pair_score,"retry":loop_score,"inferred_prerequisite":prereq_score,"depth3":triple_score}
        return {"trace_id":tid,"hard_violations":hard,"scores":scores,
                "score":max(scores.values()),"d3_eligible":d3_eligible,
                "d3_evaluated":d3_evaluated,"inferred_reason":inferred},(n,p,v)

    def score_trace(self,trace_id,tool_seq):
        tid,seq=next(_trace_items({trace_id:tool_seq}))
        return self._analyze(tid,seq)[0]

    def calibrate(self,clean_traces,target_fpr=.059):
        """Upper empirical quantile of independent, trusted clean traces.
        No labels/perturbed candidates used; conservative on tied scores.
        This is an in-sample calibration budget, not a future FPR guarantee."""
        self._require_baseline()
        fpr=_finite_number(target_fpr,"target_fpr",0,1)
        if fpr>=1:
            raise ValueError("target_fpr must be < 1")
        scores=[]
        for tid,seq in _trace_items(clean_traces):
            r=self._analyze(tid,seq)[0]
            if r["hard_violations"]:
                raise ValueError(f"Clean calibration trace {tid} violates policy/data contract")
            scores.append(r["score"])
        return _apply_pooled_calibration([self],scores,fpr,max(self.min_support,20))

    def _decorate(self,r):
        cutoff=self._calibration["threshold"]
        r["statistical_alert"]=r["score"]>=cutoff
        r["flagged"]=bool(r["hard_violations"]) or r["statistical_alert"]
        r["reasons"]=[h["reason"] for h in r["hard_violations"]]
        r["reasons"].extend(f"Statistical {name}: normalized severity {s:.3g} >= {cutoff:.3g}" for name,s in r["scores"].items() if s>=cutoff)
        return r

    def check_single_trace(self,trace_id,tool_seq):
        r=self._decorate(self.score_trace(trace_id,tool_seq))
        return r if r["flagged"] else None

    def evaluate(self,candidate_traces,version="candidate",min_traces=1,
                 max_stat_alert_rate=.10,prob_threshold=.10,presence_drop_threshold=.15,
                 loop_ratio=1.35,fail_on_batch_drift=True,max_exemplars=5):
        self._require_baseline()
        t=time.perf_counter()
        _integer(min_traces,"min_traces")
        _integer(max_exemplars,"max_exemplars",0)
        rate_limit=_finite_number(max_stat_alert_rate,"max_stat_alert_rate",0,1)
        if _finite_number(prob_threshold,"prob_threshold",0,1)==0:
            raise ValueError("prob_threshold must be positive")
        if _finite_number(presence_drop_threshold,"presence_drop_threshold",0,1)==0:
            raise ValueError("presence_drop_threshold must be positive")
        _finite_number(loop_ratio,"loop_ratio",1)
        if type(fail_on_batch_drift) is not bool:
            raise ValueError("fail_on_batch_drift must be boolean")
        rows=list(_trace_items(candidate_traces))
        nrows=len(rows);k=self.k
        a=self._arrays
        ps=np.zeros((k,k));pc=np.zeros((k,k),np.int64)
        cp=np.zeros(k);cs=np.zeros(k)
        hard=stats=flagged=eligible=d3=hard_policy=zero=0
        hard_examples=[];stat_examples=[];hard_counts=defaultdict(int)
        for tid,seq in rows:
            r,(n,p,v)=self._analyze(tid,seq)
            self._decorate(r)
            ps[v]+=p[v];pc[v]+=1;cp+=(n>0);cs+=n
            eligible+=r["d3_eligible"];d3+=r["d3_evaluated"]
            hard+=bool(r["hard_violations"]);stats+=r["statistical_alert"];flagged+=r["flagged"]
            hard_policy+=any(h["kind"]=="POLICY" for h in r["hard_violations"])
            zero+=any(h["kind"]=="ZERO_CRITICAL_SIGNAL" for h in r["hard_violations"])
            for h in r["hard_violations"]:
                hard_counts[h.get("rule_id",h["kind"])]+=1
            # Prioritize hard examples even if statistical examples hit cap.
            if r["hard_violations"] and len(hard_examples)<max_exemplars:hard_examples.append(r)
            elif r["statistical_alert"] and len(stat_examples)<max_exemplars:stat_examples.append(r)
        batch=[]
        if nrows>=self.min_support:
            mean=np.divide(ps,pc,out=np.zeros_like(ps),where=pc>0)
            valid=self._mask2&(pc>=self.min_support)&(a["pair_support"]>=self.min_support)
            delta=mean-a["pair_mean"]
            for i,j in np.argwhere(valid & (np.abs(delta)>=prob_threshold)):
                batch.append({"kind":"PAIR_SHIFT","tools":[self.tools[i],self.tools[j]],"delta":float(delta[i,j])})
            pres=cp/nrows;calls=cs/nrows
            for i,tool in enumerate(self.tools):
                drop=a["presence_rate"][i]-pres[i]
                if a["presence_rate"][i]>=.5 and drop>=presence_drop_threshold:
                    batch.append({"kind":"PRESENCE_DROP","tool":tool,"delta":float(drop)})
                old=a["call_mean"][i]
                if old>=.05 and calls[i]-old>=.25 and calls[i]/old>=loop_ratio:
                    batch.append({"kind":"RETRY_SHIFT","tool":tool,"ratio":float(calls[i]/old)})
        stat_rate=stats/nrows if nrows else 0.
        causes=[]
        if nrows<min_traces:causes.append("EMPTY_OR_INSUFFICIENT_DATA")
        if hard_policy:causes.append("EXPLICIT_POLICY_VIOLATION")
        if zero:causes.append("ZERO_CRITICAL_SIGNAL")
        if stat_rate>rate_limit:causes.append("STATISTICAL_ALERT_BUDGET_EXCEEDED")
        if fail_on_batch_drift and batch:causes.append("BATCH_DRIFT")
        return {"status":"FAIL" if causes else "PASS","fail_reasons":causes,
                "fail_reason":causes[0] if causes else None,
                "baseline_version":self.baseline["version"],"candidate_version":version,
                "baseline_traces":self.baseline["num_traces"],"candidate_traces":nrows,
                "elapsed_ms":(time.perf_counter()-t)*1000,
                "depth3_mode":self.mode,"depth3_eligible":eligible,"depth3_evaluated":d3,
                "explicit_rule_count":len(self._rules),"hard_trace_count":hard,
                "policy_violation_trace_count":hard_policy,"zero_signal_trace_count":zero,
                "hard_violation_counts":dict(hard_counts),"statistical_alert_count":stats,
                "statistical_alert_rate":stat_rate,"max_stat_alert_rate":rate_limit,
                "statistical_threshold":self._calibration["threshold"],
                "batch_drift_blocks":fail_on_batch_drift,
                "flagged_trace_count":flagged,"batch_drift_count":len(batch),"batch_drifts":batch[:20],
                "exemplars":(hard_examples+stat_examples)[:max_exemplars]}


def _apply_pooled_calibration(models,scores,fpr,min_count):
    if len(scores)<min_count:
        raise ValueError(f"At least {min_count} trusted clean calibration traces required")
    cap=math.floor(len(scores)*fpr+1e-12)
    ranked=sorted(scores,reverse=True)
    # Strict > boundary; nextafter implements it with a >= check and handles ties.
    # Never make the default detector more sensitive using a small clean sample.
    threshold=max(1.0,float(np.nextafter(ranked[cap],np.inf)))
    cal={"method":"clean_empirical_quantile" if len(models)==1 else "pooled_clean_empirical_quantile",
         "threshold":threshold,"sample_count":len(scores),"target_fpr":fpr,
         "observed_fpr":sum(s>=threshold for s in scores)/len(scores)}
    for model in models:
        model._calibration=dict(cal); model.baseline["calibration"]=dict(cal)
    return dict(cal)


def calibrate_grouped(models,clean_by_group,target_fpr=.059):
    """Shared empirical threshold for a routed collection of fitted baselines.
    Budget is global, not per group. Routing should use trusted task metadata."""
    fpr=_finite_number(target_fpr,"target_fpr",0,1)
    if fpr>=1:raise ValueError("target_fpr must be < 1")
    if not models or not isinstance(clean_by_group,dict) or set(clean_by_group)-set(models):
        raise ValueError("Unknown group or no models")
    scores=[]
    for model in models.values():model._require_baseline()
    for group,traces in clean_by_group.items():
        model=models[group]
        for tid,seq in _trace_items(traces):
            result=model._analyze(tid,seq)[0]
            if result["hard_violations"]:raise ValueError(f"Clean calibration trace {tid} violates policy/data contract")
            scores.append(result["score"])
    return _apply_pooled_calibration(list(models.values()),scores,fpr,max(20,max(m.min_support for m in models.values())))


def format_pr_report(r):
    return ("## OrderSketch AgentGuard v0.3: "+r["status"]+"\n\n"
        +f"- Traces: {r['candidate_traces']} (baseline {r['baseline_traces']})\n"
        +f"- Explicit rules: {r['explicit_rule_count']}; policy violations: {r['policy_violation_trace_count']}; zero-signal traces: {r['zero_signal_trace_count']}\n"
        +("  - WARNING: no explicit security rules configured. Statistical alerts do not enforce authorization.\n" if r["explicit_rule_count"]==0 else "")
        +f"- Statistical alerts: {r['statistical_alert_count']} ({r['statistical_alert_rate']:.1%}; budget {r['max_stat_alert_rate']:.1%})\n"
        +f"- Depth 3: {r['depth3_mode']}; evaluated {r['depth3_evaluated']} traces\n"
        +f"- Batch drift diagnostics: {r['batch_drift_count']} (blocking={r['batch_drift_blocks']})\n"
        +f"- Gate reasons: {', '.join(r['fail_reasons']) or 'none'}\n"
        +f"- Runtime: {r['elapsed_ms']:.2f} ms (local, no LLM calls)\n\n"
        +"See structured JSON report for exemplars and diagnostics. Tool names and trace IDs may be sensitive; no raw arguments are retained by this gate.\n")


def _demo():
    policy={"schema":1,"rules":[{"id":"auth","targets":["refund"],"before_any_of":["auth"]}]}
    g=AgentGuardClient(["auth","verify","refund"],policy=policy)
    base={str(i):["auth","verify","refund"] for i in range(20)}
    g.fit_baseline(base)
    assert g.evaluate(base)["status"]=="PASS"
    edited=dict(base);edited["0"]=["verify","refund"]
    result=g.evaluate(edited)
    assert result["status"]=="FAIL" and result["policy_violation_trace_count"]==1
    assert g.evaluate({})["status"]=="FAIL"
    print(format_pr_report(result))


def main():
    ap=argparse.ArgumentParser(description="OrderSketch AgentGuard v0.3")
    s=ap.add_subparsers(dest="cmd",required=True)
    s.add_parser("demo")
    b=s.add_parser("baseline")
    b.add_argument("--input",required=True);b.add_argument("--tools",required=True)
    b.add_argument("--out",required=True);b.add_argument("--version",default="v1")
    b.add_argument("--policy");b.add_argument("--depth3",choices=["off","adaptive","full"],default="off")
    b.add_argument("--min-support",type=int,default=5);b.add_argument("--infer-prereq",action="store_true")
    b.add_argument("--pair-deviation",type=float,default=.5);b.add_argument("--loop-z",type=float,default=4)
    b.add_argument("--triple-deviation",type=float,default=.3);b.add_argument("--format",choices=["auto","otel_jsonl","otlp_json","langfuse_json"],default="auto")
    c=s.add_parser("calibrate")
    c.add_argument("--baseline",required=True);c.add_argument("--clean",required=True)
    c.add_argument("--target-fpr",type=float,default=.059);c.add_argument("--out",required=True);c.add_argument("--format",choices=["auto","otel_jsonl","otlp_json","langfuse_json"],default="auto")
    p=s.add_parser("check")
    p.add_argument("--baseline",required=True);p.add_argument("--candidate",required=True)
    p.add_argument("--version",default="candidate");p.add_argument("--min-traces",type=int,default=1)
    p.add_argument("--max-stat-alert-rate",type=float,default=.10)
    p.add_argument("--prob-threshold",type=float,default=.10)
    p.add_argument("--batch-report-only",action="store_true",help="Report batch drift without blocking; explicit violations always block.")
    p.add_argument("--max-exemplars",type=int,default=5)
    p.add_argument("--report",default="");p.add_argument("--json-report",default="");p.add_argument("--format",choices=["auto","otel_jsonl","otlp_json","langfuse_json"],default="auto")
    args=ap.parse_args()
    try:
        if args.cmd=="demo":_demo();return 0
        if args.cmd=="baseline":
            policy=json.loads(Path(args.policy).read_text()) if args.policy else None
            cfg=StatisticalConfig(pair_deviation=args.pair_deviation,loop_z=args.loop_z,
                                  triple_deviation=args.triple_deviation,infer_prereq=args.infer_prereq)
            g=AgentGuardClient([x.strip() for x in args.tools.split(",")],depth3_mode=args.depth3,
                               policy=policy,min_support=args.min_support,config=cfg)
            g.fit_baseline(parse_traces(args.input, args.format),args.version)
            g.save_baseline(args.out)
            return 0
        g=AgentGuardClient.load_baseline(args.baseline)
        if args.cmd=="calibrate":
            print(json.dumps(g.calibrate(parse_traces(args.clean, args.format),args.target_fpr)))
            g.save_baseline(args.out);return 0
        r=g.evaluate(parse_traces(args.candidate, args.format),args.version,min_traces=args.min_traces,
                     max_stat_alert_rate=args.max_stat_alert_rate,prob_threshold=args.prob_threshold,
                     fail_on_batch_drift=not args.batch_report_only,max_exemplars=args.max_exemplars)
        report=format_pr_report(r);print(report)
        if args.report:Path(args.report).write_text(report,encoding="utf-8")
        if args.json_report:Path(args.json_report).write_text(json.dumps(r,indent=2,allow_nan=False),encoding="utf-8")
        return 0 if r["status"]=="PASS" else 1
    except (ValueError,RuntimeError,OSError,KeyError,TypeError,OverflowError) as exc:
        print(f"OrderSketch input/configuration error: {exc}",file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
