"""Verify local source, rebuild, replay traces and form a deduplicated manifest."""
from wide_c import WIDE,HEADER,inputs,recover,digest,h
from wide import OUT,find
from collections import Counter
import csv,sys,subprocess
from pathlib import Path


def integer(data,pos):
    n=0
    for shift in range(0,35,7):
        x=data[pos]
        pos+=1
        n|=(x&127)<<shift
        if x<128:return n,pos
    raise ValueError("invalid length")


def bodies(binary):
    pos=8
    while pos<len(binary):
        tag=binary[pos]
        size,pos=integer(binary,pos+1)
        stop=pos+size
        if tag==10:
            count,pos=integer(binary,pos)
            for _ in range(count):
                n,pos=integer(binary,pos)
                yield binary[pos:pos+n]
                pos+=n
            if pos!=stop:raise ValueError("truncated code")
            return
        pos=stop


def audit(root,zig):
    inventory=sorted(find(root),key=lambda r:(bool(r[4]),-r[3],r[2],r[0],r[1]))
    data={}
    for i,r,body in inputs(root):
        if list(map(str,inventory[i-1]))!=list(r.values()):
            raise ValueError("changed pool")
        data[i]=(r,body)
    if len(data)!=len(inventory):raise ValueError("pool size")
    ids=list(map(int,(WIDE/'ids.txt').read_text().split()))
    if len(set(ids))!=len(ids):raise ValueError("repeat")
    accepted=[]
    stats=Counter()
    seen=set()
    with (OUT/'verified.csv').open() as f:
        for r in csv.DictReader(f):
            seen.update((r['sha256'],r['masked']))
    for offset in range(0,len(ids),400):
        b=offset//400
        idx=ids[offset:offset+400]
        code={}
        for i in idx:
            r,body=data[i]
            code[i]=recover(i,body,int(r["address"]))[0]
        path=WIDE/f'group{b}.c'
        if path.read_text()!=HEADER+''.join(code.values()):raise ValueError("stale drafts")
        obj=WIDE/'repeat.o'
        wasm=WIDE/'repeat.wasm'
        subprocess.run([zig,'cc','-target','wasm32-freestanding','-O2','-Werror','-ffp-contract=off','-c',str(path),'-o',str(obj)],check=True)
        subprocess.run([zig,'wasm-ld','--no-entry','--allow-undefined',str(obj),'-o',str(wasm)],check=True)
        compiled=list(bodies(wasm.read_bytes()))
        if compiled!=list(bodies(path.with_suffix('.wasm').read_bytes())) or len(compiled)!=len(idx):
            raise ValueError(("rebuild",b,len(compiled),len(idx)))
        trace=WIDE/f'run128_{b}.jsonl'
        subprocess.run(['node','wide_verify.js',str(trace),str(wasm),'128'],check=True,capture_output=True)
        with Path(str(trace)+'.csv').open() as f:
            records=list(csv.reader(f))
        results={int(r[0]):r[1:] for r in records}
        if len(results)!=len(records) or not set(results)<=set(idx):raise ValueError("bad trace")
        for i,blob in zip(idx,compiled):
            if i not in results:
                stats['incomplete']+=1
                continue
            status,x,y,c,d=results[i]
            if status!='pass':
                stats[status]+=1
                continue
            row=data[i][0].copy()
            if row['anchor']!='1' or min(int(x),int(y))<2:raise ValueError("weak")
            if min(int(c),int(d))!=int(row['calls']):
                stats['partial_calls']+=1
                continue
            source_hash=digest(code[i].split('{',1)[1].encode())
            hashes={row['sha256'],row['masked'],source_hash,digest(blob)}
            if seen.intersection(hashes):
                stats['repeat']+=1
                continue
            seen.update(hashes)
            row.update(id=i,group=b,source_hash=source_hash,object_sha256=digest(blob),cases=256,distinct0=x,distinct811=y)
            accepted.append(row)
            stats['calls' if int(row['calls']) else 'leaf']+=1
    print(stats,len(accepted),sum(int(r['size']) for r in accepted))
    with (WIDE/'verified.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(accepted[0]))
        w.writeheader()
        w.writerows(accepted)


if __name__=='__main__':
    audit(Path(sys.argv[1]),sys.argv[2])
