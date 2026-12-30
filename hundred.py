"""Deterministic stratum selection and isolated m2c/Clang measurements."""
import argparse, csv, hashlib, re, struct, subprocess, sys, time, json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from collections import Counter
import rabbitizer as rz
from elftools.elf.elffile import ELFFile
from pilot import boot, PICKS, ROOT

OUT = ROOT / "local" / "parallel"
TARGET = "SCUS_975.58"


def decode(code, a):
    return [rz.Instruction(w, a+4*i, rz.InstrCategory.R5900)
            for i,(w,) in enumerate(struct.iter_unpack("<I",code))]


def strata(root):
    syms, start, text = boot(root/TARGET)
    labels = {a:n for n,a in syms.items() if start <= a < start+len(text)}
    bounds = set(labels) | {start+len(text)}
    for (word,) in struct.iter_unpack("<I", text):
        if word >> 26 == 3:
            bounds.add((word & 0x3ffffff)*4)
    pool = {}
    prev = None
    for end in sorted(bounds):
        a,prev = prev,end
        if a not in labels or not 24 <= end-a <= 4096:
            continue
        name = labels[a]
        if name.split("__")[0] in PICKS or name.startswith(("sce","_")):
            continue
        code = text[a-start:end-start]
        ops = decode(code,a)
        while len(ops)>2 and ops[-1].isNop() and not ops[-2].isJrRa():
            ops.pop()
        if len(ops)<6 or not ops[-2].isJrRa() or any(not x.isValid() for x in ops):
            continue
        if any(x.isBranch() and not a<=x.getBranchVramGeneric()<a+4*len(ops) for x in ops):
            continue
        features = set()
        if any(x.isBranch() and x.getBranchOffset()<0 for x in ops):
            features.add("loop")
        if any(x.isFloat() or x.getOpcodeName() in ("lwc1","swc1") for x in ops):
            features.add("float")
        if any(x.isFunctionCall() for x in ops):
            features.add("call")
        # Absolute high half in the EE address region and multiple distinct memory operands.
        mem = {x.disassemble().split(",")[-1] for x in ops
               if "(" in x.disassemble() and "$sp)" not in x.disassemble()
               and x.getOpcodeName().startswith(("l","s"))}
        if len(mem)>=2 and any(x.getOpcodeName()=="lui" and 0x1de<=x.getImmediate()<=0x205 for x in ops):
            features.add("global")
        body = code[:4*len(ops)]
        pool.setdefault(body,(a,name,features))
    taken = set()
    for cat in ("global","loop","float","call"):
        options = sorted((len(b),a,n,b) for b,(a,n,f) in pool.items() if cat in f and a not in taken)
        print(cat, len(options), flush=True)
        if len(options)<20:
            raise ValueError(cat)
        for j in range(20):
            _,a,n,b = options[(2*j+1)*len(options)//40]
            taken.add(a)
            yield cat,TARGET,a,n,b


def render(addr, code):
    ops = decode(code,addr)
    targets = {x.getBranchVramGeneric() for x in ops if x.isBranch()}
    lines = [".text","glabel subject"]
    for i,x in enumerate(ops):
        pc = addr+4*i
        if pc in targets:
            lines.append(f".L{pc:x}:")
        if x.isBranch():
            line=x.disassemble(f".L{x.getBranchVramGeneric():x}")
        elif x.isJType():
            line=x.disassemble(f"ext_{x.getInstrIndexAsVram():x}")
        else:
            line=x.disassemble()
        lines.append("  "+" ".join(line.split()))
    return "\n".join(lines)+"\n"


def subjects(root):
    from rel_sample import select
    yield from strata(root)
    for filename,a,length in select(root):
        yield "rel", filename,a,"unnamed",(root/filename).read_bytes()[a:a+length]


def measure(index, item, args, enc):
    cat, source, addr, name, code = item
    out = OUT / f"{index:03}"
    out.mkdir(parents=True,exist_ok=True)
    (out/"unit.o").unlink(missing_ok=True)
    (out/"compiler.log").unlink(missing_ok=True)
    asm = render(addr,code)
    (out/"in.s").write_text(asm,encoding="ascii")
    def run(cmd):
        try:
            return subprocess.run(cmd,cwd=out,capture_output=True,text=True,errors="replace",timeout=45)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd,124,"","timeout")
    t = time.perf_counter()
    r=run([sys.executable,str(args.m2c),"-t","mipsee-gcc-c","--valid-syntax","in.s"])
    dt=time.perf_counter()-t
    c=r.stdout or ""
    (out/"raw.c").write_text(c,encoding="utf8")
    (out/"m2c.log").write_text(r.stderr or "",encoding="utf8")
    ok= r.returncode==0 and bool(re.search(r"\bsubject\([^;]*?\)\s*\{",c))
    marks=sorted(set(re.findall(r"\b(?:M2C_(?:ERROR|TRAP_IF|BREAK|SYNC|DIVISION|LWL|FIRST3BYTES|UNALIGNED32|PREFETCH\w*)|MULTU?_HI|GLUE_F64)\b|[Ff]ailed to|[Uu]nhandled",c)))
    built=exact=False
    clang=0
    if ok:
        header = "\n".join(f"typedef {sign} {typ} {prefix}{bits};"
                             for bits,typ in [(8,"char"),(16,"short"),(32,"int"),(64,"long long")]
                             for prefix,sign in [("s","signed"),("u","unsigned")])
        (out/"unit.c").write_text(header+'\n#define NULL ((void*)0)\ntypedef float f32; typedef double f64;\n#include "m2c_macros.h"\n'+c,encoding="utf8")
        t=time.perf_counter()
        b=run([str(args.zig),"cc","-target","mipsel-freestanding","-O2","-fomit-frame-pointer",
               "-fno-pic","-fno-stack-protector","-fno-sanitize=all","-std=gnu99","-Wno-implicit-function-declaration",
               "-I",str(args.m2c.parent),"-c","unit.c","-o","unit.o"])
        clang=time.perf_counter()-t
        (out/"compiler.log").write_text(b.stderr,encoding="utf8")
        if b.returncode==0:
            with (out/"unit.o").open("rb") as f:
                elf=ELFFile(f)
                raw=elf.get_section_by_name(".text").data()
                built=bool(raw)
                exact=code==raw and not elf.get_section_by_name(".rel.text") and not elf.get_section_by_name(".rela.text")
    if enc is None:  # Behavior-only checks need no tokenizer or vocabulary download.
        return dict(strict=int(built and not marks), equal=int(exact))
    return dict(id=index,group=cat,source=source,address=hex(addr),name=name,size=len(code),
                draft=int(ok),marks="|".join(marks),object_ok=int(built),strict=int(built and not marks),
                equal=int(exact),asm_tokens=len(enc.encode_ordinary(asm)),c_tokens=len(enc.encode_ordinary(c)),
                diagnostic_tokens=len(enc.encode_ordinary((r.stderr or "")+(b.stderr if ok else ""))),
                m2c_s=round(dt,4),cc_s=round(clang,4))


def main():
    global OUT
    import tiktoken
    parser=argparse.ArgumentParser()
    for k in ("root","m2c","zig"):
        parser.add_argument(k,type=lambda s:Path(s).resolve(strict=True))
    parser.add_argument("--workers",type=int,default=3)
    parser.add_argument("--serial",action="store_true")
    args=parser.parse_args()
    if args.serial:
        args.workers=1
        OUT=ROOT/"local"/"serial"
    else:
        OUT=ROOT/"local"/"parallel"
    enc=tiktoken.get_encoding("o200k_base")
    OUT.mkdir(parents=True,exist_ok=True)
    t=time.perf_counter()
    items=list(subjects(args.root))
    if len(items)!=100 or len({x[-1] for x in items})!=100:
        raise ValueError("duplicate or missing body")
    with ThreadPoolExecutor(args.workers) as pool:
        rows=list(pool.map(lambda p:measure(*p,args,enc),enumerate(items,1)))
    with (OUT/"results.csv").open("w",newline="",encoding="utf8") as f:
        writer=csv.DictWriter(f,fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    elapsed=time.perf_counter()-t
    (OUT/"wall.json").write_text(json.dumps(dict(workers=args.workers,seconds=elapsed)))
    print("wall",elapsed)
    for g in ("global","loop","float","call","rel","all"):
        print(g,[sum(r[k] for r in rows if g in ("all",r["group"])) for k in
                 ("size","draft","object_ok","strict","equal","asm_tokens","c_tokens","diagnostic_tokens","m2c_s","cc_s")])


if __name__=="__main__":
    main()
