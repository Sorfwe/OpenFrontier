"""Expanded function discovery using local call and pointer fixups."""
import csv, re, sys, struct
from pathlib import Path
from collections import Counter
from survey import h, OUT, masked, digest, JR_RA
from rel_sample import local_targets

WIDE=OUT.parent/'wide'
RET=re.compile(b'\x08\x00\xe0\x03')

def anchors(d):
    hd=struct.unpack_from('<15I',d)
    refs=set(local_targets(d))
    off=0
    pos=hd[13]
    while pos<hd[11]:
        tag=d[pos]
        pos+=1
        if tag<4:
            off,=struct.unpack_from('<I',d,pos)
            pos+=4
            if not off: break
        else:
            off+=tag&252
        if tag&3==3:
            v,=struct.unpack_from('<I',d,off)
            if 256<=v<hd[7] and v%8==0: refs.add(v)
    return refs


def images(root):
    names,start,text=h.boot(root/h.TARGET)
    refs={x-start for x in names.values() if start<=x<start+len(text)}
    refs.update((w&0x3ffffff)*4-start for w, in struct.iter_unpack('<I',text) if w>>26==3)
    yield h.TARGET,text,text,start,refs,len(text)
    for p in sorted((root/'BIN').glob('*.REL')):
        d=p.read_bytes()
        yield 'BIN/'+p.name,d,masked(d),0,anchors(d),struct.unpack_from('<15I',d)[7]


def find(root):
    taken=set()
    with (OUT/'verified.csv').open() as f:
        for r in csv.DictReader(f):
            taken.update((r['sha256'],r['masked']))
    known=[(h.TARGET,x,l) for x,l in [(0x1de8330,52),(0x1dedff0,104),(0x1de8120,28),(0x1de8140,16),(0x1de8198,36),(0x1df13c8,52),(0x1df1400,36)]]
    known.extend([('BIN/2005.REL',0x23258,24),('BIN/2001.REL',0x9ffb8,40)])
    for src,d,norm,base,refs,limit in images(root):
        for s,a,n in known:
            if src==s:
                taken.update(digest(x[a-base:a-base+n]) for x in (d,norm))
    seen=set()
    for src,d,norm,base,refs,limit in images(root):
        prev=0
        for m in RET.finditer(d,0 if base else 256,limit):
            if m.start()%4: continue
            end=m.start()+8
            start=(prev+7)&~7
            prev=end
            if not start or end-start<12: continue
            a=next((j for j in range((end-12)&~7,max(start-1,end-2056),-8) if j in refs),start)
            if end-a>2048 or end-a<12: continue
            key=bytes(norm[a:end])
            if key in seen: continue
            body=d[a:end]
            if body in seen: continue
            seen.update((key,body))
            if digest(body) in taken or digest(key) in taken: continue
            ops=h.decode(body,a+base)
            if any(not o.isValid() or (o.isBranch() and not a+base<=o.getBranchVramGeneric()<end+base) or o.getOpcodeName()=='j' for o in ops): continue
            calls=sum(o.isFunctionCall() for o in ops)
            yield src,a+base,len(body),int(a in refs),calls,digest(body),digest(key)

if __name__=='__main__':
    WIDE.mkdir(exist_ok=True)
    rows=sorted(find(Path(sys.argv[1])),key=lambda r:(bool(r[4]),-r[3],r[2],r[0],r[1]))
    with (WIDE/'pool.csv').open('w',newline='') as f:
        w=csv.writer(f)
        w.writerow('source address size anchor calls sha256 masked'.split())
        w.writerows(rows)
    print(len(rows),Counter((r[3],bool(r[4]),r[2]<=128) for r in rows))
