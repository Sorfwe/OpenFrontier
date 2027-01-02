"""Local leaf-routine survey. All derived game inputs stay under local/."""
import argparse
import csv
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from
import hundred as h
from rel_sample import candidates, JR_RA

OUT = h.ROOT / "local" / "survey"
digest = lambda b: sha256(b).hexdigest()


def masked(data):
    head = unpack_from("<15I", data)
    buf = bytearray(data)

    def clear(off, kind):
        if kind in (5, 6):
            buf[off:off+2] = bytes(2)
        elif kind == 4:
            buf[off:off+4] = bytes((0, 0, 0, data[off+3] & 252))
        elif kind == 2:
            buf[off:off+4] = bytes(4)
        else:
            raise ValueError(kind)

    for off, info, _ in iter_unpack("<IIi", data[head[1]:head[3]]):
        clear(off, info & 255)
    pos, off = head[13], 0
    while pos < head[11]:
        tag = data[pos]
        pos += 1
        if tag < 4:
            off, = unpack_from("<I", data, pos)
            pos += 4
            if not off:
                break
        else:
            off += tag & 252
        clear(off, (6, 5, 4, 2)[tag & 3])
    return buf


def sources(root):
    labels, start, text = h.boot(root/h.TARGET)
    names = {v:k for k,v in labels.items() if start <= v < start+len(text)}
    points = sorted(set(names) | {start+len(text)} | {
        (w & 0x3ffffff)*4 for w, in iter_unpack("<I", text)
        if w >> 26 == 3 and start <= (w & 0x3ffffff)*4 < start+len(text)})
    for a,b in zip(points, points[1:]):
        if b-a > 528:
            continue
        code = text[a-start:b-start]
        words = [w for w, in iter_unpack("<I", code)]
        if JR_RA not in words:
            continue
        end = words.index(JR_RA)+2
        if not 0 <= len(words)-end <= 3 or any(words[end:]):
            continue
        yield h.TARGET, a, names.get(a,"unnamed"), code[:4*end], code[:4*end]
    used = set()
    for path in sorted((root/"BIN").glob("*.REL")):
        data = path.read_bytes()
        norm = masked(data)
        for a,n,_ in candidates(data):
            if n > 512:
                continue
            key = bytes(norm[a:a+n])
            if key in used:
                continue
            used.add(key)
            yield "BIN/"+path.name, a, "unnamed", data[a:a+n], key


def scan(root):
    items = []
    seen = set()
    prior = {(h.TARGET,x) for x in (0x1de8330,0x1dedff0,0x1de8120,0x1de8140,0x1de8198,0x1df13c8,0x1df1400)}
    prior.update({("BIN/2005.REL",0x23258),("BIN/2001.REL",0x9ffb8)})
    excluded = set()
    for src,a,name,body,key in sources(root):
        if (src,a) in prior:
            excluded.update((key,body))
        if len(body)<12 or key in seen or body in seen:
            continue
        seen.update((key,body))
        ops = h.decode(body,a)
        if any(not o.isValid() or o.isFunctionCall() or o.isJType() or
               (o.isBranch() and not a<=o.getBranchVramGeneric()<a+len(body))
               for o in ops) or sum(o.isJrRa() for o in ops)!=1:
            continue
        items.append((src,a,name,body,key))
    return sorted((x for x in items if not excluded.intersection(x[3:])),
                  key=lambda x:(len(x[3]), x[0], x[1]))


def main():
    p=argparse.ArgumentParser()
    for k in ("root","m2c","zig"):
        p.add_argument(k,type=lambda s:Path(s).resolve(strict=True))
    p.add_argument("--workers",type=int,default=5)
    args=p.parse_args()
    h.OUT=OUT
    OUT.mkdir(parents=True,exist_ok=True)
    items=scan(args.root)
    print("leaf pool",len(items),Counter(len(x[3])//64 for x in items),flush=True)
    def build(pair):
        i,(src,a,name,body,key)=pair
        folder=OUT/f"{i:03}"
        row=h.measure(i,("survey",src,a,name,body),args,None)
        return [i,src,hex(a),name,len(body),digest(body),digest(key),row["strict"],row["equal"]]
    with (OUT/"build.csv").open("w",newline="") as f, ThreadPoolExecutor(args.workers) as pool:
        writer=csv.writer(f)
        writer.writerow("id source address name size sha256 masked strict exact".split())
        total=0
        for row in pool.map(build,enumerate(items,1)):
            writer.writerow(row)
            f.flush()
            total+=row[-2]
            if row[0]%100==0:
                print(row[0],total,flush=True)
    print("compiled",total,flush=True)


if __name__=="__main__":
    main()
