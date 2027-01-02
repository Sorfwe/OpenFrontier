"""Cross-check the two differential runs and count unique, varied results."""
import csv
import sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from survey import OUT, digest, h, scan
from survey_check import machine


def records(name):
    with (OUT/name).open() as stream:
        rows=list(csv.DictReader(stream))
    if len({r["id"] for r in rows})!=len(rows):
        raise ValueError("duplicate IDs")
    return {r["id"]:r for r in rows}


def audit(root):
    builds=records("build.csv")
    items=scan(root)
    if len(items)!=len(builds):
        raise ValueError("incomplete builds")
    runs=[records(f"checks{i}.csv") for i in (0,811)]
    strict={i for i,r in builds.items() if r["strict"]=="1"}
    if any(set(r)!=strict for r in runs):
        raise ValueError("incomplete checks")
    passed=[]
    seen=set()
    for i,(src,addr,name,body,key) in enumerate(items,1):
        row=builds[str(i)]
        if (src,hex(addr),digest(body),digest(key))!=(row["source"],row["address"],row["sha256"],row["masked"]):
            raise ValueError("different survey input")
        if str(i) not in strict:
            continue
        results=[r[str(i)] for r in runs]
        if any(r["status"]!="pass" or int(r["distinct"])<2 for r in results):
            continue
        if seen.intersection((key,body)):
            raise ValueError("duplicate bytes")
        seen.update((key,body))
        folder=OUT/f"{i:03}"
        if any((folder/n).stat().st_size for n in ("compiler.log","m2c.log")):
            continue
        signature=(folder/"raw.c").read_text().split("subject(",1)[1].split(")",1)[0]
        if any(t in signature for t in ("s64","u64","f32","f64")):
            continue
        if (folder/"in.s").read_text()!=h.render(addr,body):
            raise ValueError("wrong input")
        if not (folder/"unit.c").read_text().endswith((folder/"raw.c").read_text()):
            raise ValueError("wrong draft")
        with (folder/"unit.o").open("rb") as f:
            obj=ELFFile(f)
            if any(obj.get_section_by_name(n) is not None for n in (".rel.text",".rela.text")):
                raise ValueError("relocated object")
            compiled=obj.get_section_by_name(".text").data()
        if not compiled or int(row["exact"])!=int(compiled==body):
            raise ValueError("object mismatch")
        # Check the 12-byte exact match against explicit expectations as well.
        if compiled==body:
            orig=machine(body,False)
            if src=="BIN/1001.REL" and addr==0x749e0:
                for j in range(256):
                    p=0x2400000+16*j
                    v=(j*0x1020305)&0xffffffff
                    if orig(j,[p,v,0,0],"s32")!=(1,((p+68,4,v),),()):
                        raise ValueError("exact-match independent control")
        row.update(object_sha256=digest(compiled),cases=256,
                   distinct0=results[0]["distinct"],distinct811=results[1]["distinct"])
        passed.append(row)
    if len({r["object_sha256"] for r in passed})!=len(passed):
        raise ValueError("duplicate rebuilt object")
    print("pool, strict, accepted, exact, bytes",len(items),len(strict),len(passed),
          sum(int(r["exact"]) for r in passed),sum(int(r["size"]) for r in passed))
    print("boot",sum(r["source"]==h.TARGET for r in passed))
    target=OUT/"verified.csv"
    with target.open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=list(passed[0]))
        writer.writeheader()
        writer.writerows(passed)


if __name__=="__main__":
    audit(Path(sys.argv[1]))
