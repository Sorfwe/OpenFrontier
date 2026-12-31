"""Combine small integer arguments and structured fields for short chains."""
import csv,json,gc,sys,time,multiprocessing as mp,random
from pathlib import Path
from block_search import varied
from block_graph import LINK,resolve
from block_campaign import attempt,save
from block_link import reachable

def init(root):
    global bundle
    bundle=resolve(root)

def search(job):
    idx,key,phase,until=job
    rng=random.Random(8311+phase)
    for j in range(40):
        if time.monotonic()>=until:break
        mask=rng.choice([1,2,4,8,16,32,64,128,3,6,12,14,7,15,30,254])
        kind=rng.randrange(8)
        mode=0x40000000|(kind<<24)|(mask<<16)|rng.randrange(65536)
        if not attempt(bundle,key,mode,0,True):continue
        row=attempt(bundle,key,mode,0)
        if not row or not varied(row[1:4]):continue
        row=attempt(bundle,key,mode,5117)
        if row and varied(row[1:4]):return idx,mode
    gc.collect()
    return idx,None

def main(root,minutes,workers):
    until=time.monotonic()+minutes*60
    dest=LINK/'mixed'
    dest.mkdir(exist_ok=True)
    r,n,g,f,e,c=resolve(root)
    with (LINK/'block01.csv').open() as stream:
        pending={v['id']:(v['source'],int(v['address'])) for v in csv.DictReader(stream)
                 if v['status'] in ('partial','reference','constant')}
    pending={i:k for i,k in pending.items() if k in c and len(reachable(g,[k]))<=15}
    found={}
    with mp.Pool(workers,init,(root,)) as pool:
        for phase in range(2048):
            if not pending or time.monotonic()>=until:break
            for idx,mode in pool.imap_unordered(search,[(i,k,phase,until) for i,k in pending.items()]):
                if mode is None:continue
                found[idx]=mode
                pending.pop(idx)
                save(dest,'winners.json',found)
            print(phase,'found',len(found),'remaining',len(pending),flush=True)

if __name__=='__main__':main(Path(sys.argv[1]),float(sys.argv[2]),int(sys.argv[3]))
