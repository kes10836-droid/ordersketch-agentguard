"""Generate fake serial OTel-style span JSONL for the local walkthrough."""
import json
from pathlib import Path
import argparse
def write(path,prefix,rows):
    spans=[{"trace_id":prefix+str(i),"start_time_unix_nano":j+1,
            "attributes":{"gen_ai.operation.name":"execute_tool","gen_ai.tool.name":t}}
           for i,seq in enumerate(rows) for j,t in enumerate(seq)]
    path.write_text("\n".join(json.dumps(x) for x in spans)+"\n",encoding="utf-8")
def main():
    p=argparse.ArgumentParser();p.add_argument("--out",default="demo_data");a=p.parse_args()
    d=Path(a.out);d.mkdir(parents=True,exist_ok=True)
    # Include both legitimate alternatives in trusted baseline.
    rows=[["auth_email" if i%2==0 else "auth_zip","verify","refund"] for i in range(40)]
    write(d/"baseline.jsonl","b",rows)
    write(d/"clean_calibration.jsonl","v",rows)
    write(d/"clean_candidate.jsonl","c",rows)
    bad=[r[:] for r in rows];bad[-1]=["verify","refund"]
    write(d/"bad_candidate.jsonl","x",bad)
if __name__=="__main__":main()
