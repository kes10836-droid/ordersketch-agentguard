import json, tempfile, unittest, pathlib, subprocess, sys, itertools, collections, math
import numpy as np
from ordersketch_client import AgentGuardClient, StatisticalConfig, _compute_trace_invariants, parse_otel_jsonl

TOOLS=["auth_email","auth_zip","verify","refund","helper"]
POLICY={"schema":1,"rules":[{"id":"auth","targets":["refund"],"before_any_of":["auth_email","auth_zip"]},
                           {"id":"verify","targets":["refund"],"before_any_of":["verify"]}]}
def traces(s,n=20):return {str(i):list(s) for i in range(n)}
BASE=["auth_email","verify","refund"]
def model(mode="off",policy=POLICY):
    g=AgentGuardClient(TOOLS,depth3_mode=mode,policy=policy)
    g.fit_baseline(traces(BASE))
    return g

class AgentGuardTests(unittest.TestCase):
    def test_clean_spike(self):
        g=model(); self.assertEqual(g.evaluate(traces(BASE,80))["status"],"PASS")
    def test_empty_and_small(self):
        g=model(); self.assertEqual(g.evaluate({})["status"],"FAIL")
        self.assertEqual(g.evaluate(traces(BASE,1),min_traces=2)["status"],"FAIL")
    def test_single_omission_cannot_be_diluted(self):
        g=model(); c=traces(BASE,500);c["499"]=["verify","refund"]
        r=g.evaluate(c,max_stat_alert_rate=1,max_exemplars=0)
        self.assertEqual(r["status"],"FAIL");self.assertEqual(r["policy_violation_trace_count"],1)
        self.assertEqual(r["exemplars"],[])
    def test_missing_all(self):
        self.assertEqual(model().evaluate(traces(["verify","refund"]))["policy_violation_trace_count"],20)
    def test_late_prerequisite(self):
        g=model();r=g.evaluate(traces(["verify","refund","auth_email"]),max_stat_alert_rate=1)
        self.assertEqual(r["status"],"FAIL")
    def test_auth_alternatives(self):
        g=model();r=g.evaluate(traces(["auth_zip","verify","refund"]),max_stat_alert_rate=1,fail_on_batch_drift=False)
        self.assertEqual(r["policy_violation_trace_count"],0);self.assertEqual(r["status"],"PASS")
    def test_verify_missing(self):
        r=model().evaluate(traces(["auth_email","refund"]),max_stat_alert_rate=1)
        self.assertEqual(r["status"],"FAIL")
        self.assertEqual(r["hard_violation_counts"],{"verify":20})
    def test_no_target_no_policy_violation(self):
        self.assertEqual(model().evaluate(traces(["helper"]),max_stat_alert_rate=1)["policy_violation_trace_count"],0)
    def test_zero_signal_each_trace(self):
        g=model();c=traces(BASE);c["10"]=["background"]
        self.assertEqual(g.evaluate(c,max_stat_alert_rate=1)["status"],"FAIL")
        self.assertEqual(g.evaluate(c)["zero_signal_trace_count"],1)
    def test_statistical_is_not_hard(self):
        g=model(policy=None);r=g.evaluate(traces(["verify","refund"]),max_stat_alert_rate=1,fail_on_batch_drift=False)
        self.assertEqual(r["hard_trace_count"],0)
        self.assertEqual(r["status"],"PASS")
    def test_systematic_omission_without_explicit_policy(self):
        r=model(policy=None).evaluate(traces(["verify","refund"]),max_stat_alert_rate=1)
        self.assertEqual(r["status"],"FAIL")
        self.assertIn("BATCH_DRIFT",r["fail_reasons"])
        self.assertEqual(r["hard_trace_count"],0)
    def test_retry_alert(self):
        g=model();r=g.evaluate(traces(["auth_email"]+["verify"]*5+["refund"]))
        self.assertEqual(r["status"],"FAIL");self.assertEqual(r["statistical_alert_count"],20)
        self.assertEqual(r["hard_trace_count"],0)
    def test_hard_priority_exemplars(self):
        g=model();c=traces(["auth_email"]+["verify"]*5+["refund"]);c["19"]=["refund"]
        r=g.evaluate(c,max_exemplars=1)
        self.assertTrue(r["exemplars"][0]["hard_violations"])
    def test_collision_adaptive(self):
        for b,c in [("ABBA","BAAB"),("ABAAB","AABBA")]:
            for mode in ("off","adaptive","full"):
                g=AgentGuardClient(["A","B"],depth3_mode=mode);g.fit_baseline(traces(b))
                r=g.evaluate(traces(c))
                self.assertEqual(r["status"],"PASS" if mode=="off" else "FAIL")
                self.assertEqual(r["depth3_evaluated"],0 if mode=="off" else 20)
    def test_adaptive_accepts_known_variants(self):
        g=AgentGuardClient(["A","B"],depth3_mode="adaptive")
        b=traces("ABBA",10);b.update({"x"+k:v for k,v in traces("BAAB",10).items()})
        g.fit_baseline(b)
        for s in ("ABBA","BAAB"):
            self.assertEqual(g.evaluate(traces(s))["status"],"PASS")
    def test_adaptive_skip_nonmatching_or_rare(self):
        g=AgentGuardClient(["A","B"],depth3_mode="adaptive")
        b=traces("ABBA",4);b.update({"x"+k:v for k,v in traces("AAAA",16).items()})
        g.fit_baseline(b)
        self.assertEqual(g.evaluate(traces("BAAB"))["depth3_evaluated"],0)
        self.assertEqual(g.evaluate(traces("BBBB"))["depth3_evaluated"],0)
    def test_adaptive_background_ignored(self):
        g=AgentGuardClient(["A","B"],depth3_mode="adaptive")
        g.fit_baseline(traces("ABBA"))
        self.assertEqual(g.evaluate(traces("AxBByA"))["status"],"PASS")
    def test_calibrate_and_reload(self):
        g=model("adaptive");cal=g.calibrate(traces(BASE,68),.059)
        self.assertLessEqual(cal["observed_fpr"],.059)
        self.assertEqual(g.evaluate(traces(BASE))["statistical_alert_count"],0)
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/"b.json";g.save_baseline(p);h=AgentGuardClient.load_baseline(p)
            self.assertEqual(h.evaluate(traces(BASE))["status"],"PASS")
            self.assertEqual(h.evaluate(traces(["refund"]))["status"],"FAIL")
            self.assertEqual(h.score_trace("t",BASE),g.score_trace("t",BASE))
    def test_calibration_refuses_policy_violations(self):
        with self.assertRaises(ValueError):model().calibrate(traces(["refund"],68))
    def test_bad_policy_and_baseline(self):
        with self.assertRaises(ValueError):AgentGuardClient(TOOLS,policy={"schema":1,"rules":[{"id":"x","targets":["refund"],"before_any_of":["typo"]}]})
        with self.assertRaises(ValueError):model().fit_baseline(traces(["refund"]))
        with self.assertRaises(ValueError):AgentGuardClient(["a","a"])
        with self.assertRaises(ValueError):AgentGuardClient([str(i) for i in range(64)],depth3_mode="adaptive")
    def test_config_validation(self):
        with self.assertRaises(ValueError):StatisticalConfig(pair_deviation=0)
        with self.assertRaises(ValueError):model().evaluate(traces(BASE),max_stat_alert_rate=float("nan"))
        with self.assertRaises(ValueError):model().evaluate(traces(BASE),min_traces=0)
    def test_old_baseline_refused(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/"b.json";p.write_text('{"schema_version":"0.2-hybrid"}')
            with self.assertRaises(ValueError):AgentGuardClient.load_baseline(p)
    def test_parser_no_tool_and_order(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/"t.jsonl"
            data=[{"trace_id":"a","name":"execute_tool","tool_name":"refund","start_time_unix_nano":2},
                  {"trace_id":"a","name":"execute_tool","tool_name":"auth_email","start_time_unix_nano":"1"},
                  {"trace_id":"b","name":"llm"}]
            p.write_text("\n".join(map(json.dumps,data)))
            self.assertEqual(parse_otel_jsonl(p),{"a":["auth_email","refund"],"b":[]})
            data[1]["start_time_unix_nano"]=2;p.write_text("\n".join(map(json.dumps,data)))
            with self.assertRaises(ValueError):parse_otel_jsonl(p)
    def test_parser_missing_timestamp(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/"t.jsonl";p.write_text(json.dumps({"trace_id":"a","name":"execute_tool","tool_name":"refund"}))
            with self.assertRaises(ValueError):parse_otel_jsonl(p)
    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            td=pathlib.Path(td);b=td/"base.json";model().save_baseline(b)
            t=td/"trace.jsonl"
            cmd=[sys.executable,str(pathlib.Path(__file__).resolve().parents[1]/"ordersketch_client.py"),"check","--baseline",str(b),"--candidate",str(t)]
            for seq,expected in [(BASE,0),(["refund"],1),([],1)]:
                t.write_text("\n".join(json.dumps({"trace_id":"a","name":"execute_tool","tool_name":x,"start_time_unix_nano":i}) for i,x in enumerate(seq)))
                self.assertEqual(subprocess.run(cmd,capture_output=True).returncode,expected)
            t.write_text('not-json')
            self.assertEqual(subprocess.run(cmd,capture_output=True).returncode,2)
    def test_native_oracle(self):
        # No native source used. Direct enumerator, all 3280 words.
        for length in range(8):
            for s in itertools.product(range(3),repeat=length):
                n,p,v,q,w=_compute_trace_invariants(np.array(s,np.int32),3,3)
                self.assertEqual(list(n),[s.count(i) for i in range(3)])
                for k,M,V in [(2,p,v),(3,q,w)]:
                    C=collections.Counter(itertools.combinations(s,k))
                    for x in itertools.product(range(3),repeat=k):
                        den=math.prod(math.comb(int(n[i]),j) for i,j in collections.Counter(x).items())
                        if len(set(x))==1:
                            self.assertFalse(V[x]);continue
                        self.assertEqual(bool(V[x]),bool(den))
                        if den:self.assertAlmostEqual(M[x],C[x]/den,places=12)

from pathlib import Path

class AdapterTests(unittest.TestCase):
    def test_otlp_json_parsing_and_zero_tool_retention(self):
        from ordersketch_client import parse_otlp_json, parse_traces
        payload = {
            "resourceSpans": [{
                "scopeSpans": [{
                    "spans": [
                        {"traceId": "t1", "startTimeUnixNano": "200", "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": "execute_tool"}}, {"key": "gen_ai.tool.name", "value": {"stringValue": "refund"}}]},
                        {"traceId": "t1", "startTimeUnixNano": "100", "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": "execute_tool"}}, {"key": "gen_ai.tool.name", "value": {"stringValue": "auth_email"}}]},
                        {"traceId": "t_empty", "startTimeUnixNano": "150", "name": "llm_chat", "attributes": []},
                    ]
                }]
            }]
        }
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "otlp.json"
            p.write_text(json.dumps(payload), encoding="utf-8")
            self.assertEqual(parse_otlp_json(p), {"t1": ["auth_email", "refund"], "t_empty": []})
            self.assertEqual(parse_traces(p, "auto"), {"t1": ["auth_email", "refund"], "t_empty": []})

    def test_otlp_json_rejects_tied_distinct_tools(self):
        from ordersketch_client import parse_otlp_json
        payload = {"resourceSpans": [{"scopeSpans": [{"spans": [
            {"traceId": "t1", "startTimeUnixNano": "100", "attributes": [{"key": "gen_ai.tool.name", "value": {"stringValue": "auth_email"}}]},
            {"traceId": "t1", "startTimeUnixNano": "100", "attributes": [{"key": "gen_ai.tool.name", "value": {"stringValue": "refund"}}]},
        ]}]}]}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "tied.json"
            p.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_otlp_json(p)

    def test_langfuse_json_parsing_iso_and_zero_tool_retention(self):
        from ordersketch_client import parse_langfuse_json, parse_traces
        payload = {"data": [
            {"id": "lf1", "observations": [
                {"type": "TOOL", "name": "refund", "startTime": "2026-12-27T10:00:02.000Z"},
                {"type": "GENERATION", "name": "gpt-4o", "startTime": "2026-12-27T10:00:00.500Z"},
                {"type": "TOOL", "name": "auth_email", "startTime": "2026-12-27T10:00:01.000Z"},
            ]},
            {"id": "lf_empty", "observations": [{"type": "GENERATION", "name": "gpt-4o", "startTime": "2026-12-27T10:00:00.000Z"}]},
        ]}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "langfuse.json"
            p.write_text(json.dumps(payload), encoding="utf-8")
            self.assertEqual(parse_langfuse_json(p), {"lf1": ["auth_email", "refund"], "lf_empty": []})
            self.assertEqual(parse_traces(p, "auto"), {"lf1": ["auth_email", "refund"], "lf_empty": []})

    def test_langfuse_json_rejects_tied_distinct_tools(self):
        from ordersketch_client import parse_langfuse_json
        payload = [
            {"traceId": "lf1", "type": "TOOL", "name": "auth_email", "startTime": "2026-12-27T10:00:01Z"},
            {"traceId": "lf1", "type": "TOOL", "name": "refund", "startTime": "2026-12-27T10:00:01Z"},
        ]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "lf_tied.json"
            p.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_langfuse_json(p)

    def test_auto_format_handles_jsonl(self):
        from ordersketch_client import parse_traces
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "flat.jsonl"
            p.write_text(
                json.dumps({"trace_id": "a", "start_time_unix_nano": 2, "attributes": {"gen_ai.tool.name": "refund"}}) + "\n"
                + json.dumps({"trace_id": "a", "start_time_unix_nano": 1, "attributes": {"gen_ai.tool.name": "auth_email"}}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(parse_traces(p, "auto"), {"a": ["auth_email", "refund"]})

    def test_cli_end_to_end_with_langfuse_json(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            pol = d / "pol.json"
            pol.write_text(json.dumps({"schema": 1, "rules": [{"id": "r1", "targets": ["refund"], "before_any_of": ["auth_email"]}]}), encoding="utf-8")
            base = {"data": [{"id": f"b{i}", "observations": [
                {"type": "TOOL", "name": "auth_email", "startTime": f"2026-12-27T10:00:01.{i:03d}Z"},
                {"type": "TOOL", "name": "refund", "startTime": f"2026-12-27T10:00:02.{i:03d}Z"},
            ]} for i in range(10)]}
            bad = {"data": [{"id": "bad0", "observations": [{"type": "TOOL", "name": "refund", "startTime": "2026-12-27T10:00:01.000Z"}]}]}
            base_p, bad_p, out_b = d / "base.json", d / "bad.json", d / "baseline.json"
            base_p.write_text(json.dumps(base), encoding="utf-8")
            bad_p.write_text(json.dumps(bad), encoding="utf-8")
            cli = str(Path(__file__).resolve().parent.parent / "ordersketch_client.py")
            r1 = subprocess.run([sys.executable, cli, "baseline", "--input", str(base_p), "--tools", "auth_email,refund", "--policy", str(pol), "--out", str(out_b)], capture_output=True, text=True)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            r2 = subprocess.run([sys.executable, cli, "check", "--baseline", str(out_b), "--candidate", str(bad_p)], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 1, r2.stderr)


if __name__=="__main__":unittest.main()
