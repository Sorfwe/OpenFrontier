"""Build metadata tables only, never include assembly, object code or game assets."""
from pathlib import Path
import csv, json, statistics
from hundred import ROOT

folder=ROOT/"local"
dest=ROOT/"results"
dest.mkdir(exist_ok=True)


def table(filename,rows):
    with (dest/filename).open("w",encoding="utf-8",newline="") as out:
        writer=csv.DictWriter(out,fieldnames=list(rows[0]),lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def read(mode):
    with (folder/mode/"results.csv").open(encoding="utf8") as f:
        return list(csv.DictReader(f))


def build():
    data=read("parallel")
    serial=read("serial")
    if len(data)!=100 or len(serial)!=100:
        raise ValueError("need both runs")
    evidence=json.loads((folder/"reuse.json").read_text(encoding="utf8"))
    strong=[{**x,"sac":" | ".join(x["sac"]),"example":"@".join(x["example"][:2])}
            for x in evidence["evidence"] if x["length"]>=32 and x["bounded"]]
    table("matches.csv",strong)
    candidates=evidence["symbol_matches"]
    table("boot.csv",[dict(name=n,**{k:("size_candidate" if n in v["length_candidates"] else
                     "name_only" if n in v["names"] else "") for k,v in candidates.items()})
                     for n in sorted(set().union(*(v["names"] for v in candidates.values())))])
    for a,b in zip(data,serial):
        if any(a[k]!=b[k] for k in a if not k.endswith("_s")):
            raise ValueError("different runs at "+a["id"])
        a["serial_s"]=round(float(b["cc_s"])+float(b["m2c_s"]),4)
        a["unknown_type"]=int("M2C_UNK" in (folder/"parallel"/a["id"].zfill(3)/"raw.c").read_text(encoding="utf8"))
        a["name_size_lead"]=int(any(a["name"] in v["length_candidates"] for v in candidates.values()))
        a["packet"]=sum(int(a[k]) for k in ("asm_tokens","c_tokens","diagnostic_tokens"))
        a["review_unit"]=a["packet"]+500+int(a["c_tokens"])
    table("hundred.csv",data)
    for group in ("global","loop","float","call","rel","all"):
        items=[r for r in data if group in ("all",r["group"])]
        print(group, [sum(int(r[k]) for r in items) for k in ("size","draft","object_ok","strict","equal","packet")])
    print("median",statistics.median(x["packet"] for x in data))
    scenarios=[]
    for count in [15000,25000,40000]:
        for light,heavy in [(1,2),(2,4),(3,8)]:
            cost=sum(x["review_unit"]*(light if int(x["strict"]) else heavy) for x in data)*count//100
            scenarios.append(dict(units=count,clean_rounds=light,other_rounds=heavy,
                                  tokens=cost,hours_200k=round(cost/200000,2)))
    table("scenarios.csv",scenarios)
    print("candidate names",sum(x["name_size_lead"] for x in data))


if __name__=="__main__":
    build()
