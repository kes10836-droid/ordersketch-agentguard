"""Repeat frozen tau-bench retail regression benchmark with v0.3.
Usage: python benchmarks/repeat.py /path/normalized.json MODE POLICY --out file
MODE off/adaptive/full, POLICY none/auth. Same trial/group refs as v0.2.
Only validation clean traces calibrate thresholds. Explicit auth scenario is
domain-informed, not directly comparable to generic unsupervised systems."""
import argparse, collections, json, math, resource, statistics, time, pathlib, sys
import numpy as np
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from ordersketch_client import AgentGuardClient, calibrate_grouped, StatisticalConfig

def metrics(rows,p):
    y=np.array([r["bad"] for r in rows],bool);p=np.array(p,bool)
    tp=int((p&y).sum());tn=int((~p&~y).sum());fp=int((p&~y).sum());fn=int((~p&y).sum())
    rec=tp/max(1,tp+fn);fpr=fp/max(1,fp+tn)
    return {"n":len(y),"tp":tp,"tn":tn,"fp":fp,"fn":fn,"accuracy":(tp+tn)/len(y),"balanced_accuracy":(rec+1-fpr)/2,"recall":rec,"fpr":fpr}
def groups(rows):
    out=collections.defaultdict(dict)
    for r in rows:out[r["group"]][r["id"]]=r["seq"]
    return out
def main():
    ap=argparse.ArgumentParser();ap.add_argument("data");ap.add_argument("mode",choices=["off","adaptive","full"]);ap.add_argument("policy",choices=["none","auth"]);ap.add_argument("--out",required=True)
    args=ap.parse_args()
    d=json.loads(pathlib.Path(args.data).read_text());train={r["id"]:r["seq"] for r in d["train"]}
    auth=["find_user_id_by_name_zip","find_user_id_by_email"]
    protected=("get_order","get_user","get_product","modify","cancel","exchange","return")
    pol={"schema":1,"rules":[{"id":"identification_before_selected_tools","targets":[t for t in d["vocab"] if t.startswith(protected)],"before_any_of":auth}]} if args.policy=="auth" else None
    t=time.perf_counter()
    models={}
    for group,ids in d["refs"].items():
        m=AgentGuardClient(d["vocab"],depth3_mode=args.mode,policy=pol);m.fit_baseline({i:train[i] for i in ids},group);models[group]=m
    fit_ms=(time.perf_counter()-t)*1000
    val=d["held"]["val"]["controlled"];test=d["held"]["test"]["controlled"]
    clean=[r for r in val if r["bad"]==0]
    def score(rows):
        return [models[r["group"]].score_trace(r["id"],r["seq"]) for r in rows]
    # Capture default stats before calibration.
    def pack(rows,res,threshold):
        pred=[bool(s["hard_violations"]) or s["score"]>=threshold for s in res]
        return {"metrics":metrics(rows,pred),
                "by_kind":{k:sum(p for p,r in zip(pred,rows) if r.get("kind")==k)/sum(r.get("kind")==k for r in rows) for k in sorted({r["kind"] for r in rows if "kind" in r})},
                "hard_flags":sum(bool(s["hard_violations"]) for s in res),"d3_eligible":sum(s["d3_eligible"] for s in res),
                "d3_evaluated":sum(s["d3_evaluated"] for s in res),
                "predictions":[{"id":r["id"],"task":r["task"],"kind":r.get("kind"),"truth":r["bad"],"hard":bool(s["hard_violations"]),"score":s["score"],"scores":s["scores"],"pred":int(p)} for r,s,p in zip(rows,res,pred)]}
    vs=score(val);ts=score(test);rs=score(d["held"]["test"]["real"])
    cal=calibrate_grouped(models,groups(clean),target_fpr=4/68)
    threshold=cal["threshold"]
    out={"mode":args.mode,"policy":args.policy,"fit_ms":fit_ms,"calibration":cal,
         "default":{"val":pack(val,vs,1),"test":pack(test,ts,1),"real_test":pack(d["held"]["test"]["real"],rs,1)},
         "calibrated":{"val":pack(val,vs,threshold),"test":pack(test,ts,threshold),"real_test":pack(d["held"]["test"]["real"],rs,threshold)}}
    timings=[];expected=out["calibrated"]["test"]["predictions"]
    for _ in range(9):
        st=time.perf_counter()
        flagged=set();count=0;d3=0
        for group,rows in groups(test).items():
            # Full CI evaluation with all exemplars returned; no policy bypass.
            r=models[group].evaluate(rows,max_exemplars=len(rows))
            flagged.update(ex["trace_id"] for ex in r["exemplars"]);count+=r["flagged_trace_count"];d3+=r["depth3_evaluated"]
        timings.append((time.perf_counter()-st)*1000)
        assert count==len(flagged)
        assert flagged=={r["id"] for r in expected if r["pred"]}
        assert d3==out["calibrated"]["test"]["d3_evaluated"]
    out["gate_time_ms_median"]=statistics.median(timings);out["gate_times_ms"]=timings
    out["peak_rss_mib"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024
    pathlib.Path(args.out).write_text(json.dumps(out,indent=2,allow_nan=False))
    print(args.mode,args.policy, "threshold",round(threshold,4),"default",out["default"]["test"]["metrics"],
          "cal",out["calibrated"]["test"]["metrics"],"kind",out["calibrated"]["test"]["by_kind"],"D3",out["calibrated"]["test"]["d3_evaluated"],"time",round(out["gate_time_ms_median"],2),"RSS",round(out["peak_rss_mib"],2),flush=True)
if __name__=="__main__":main()
