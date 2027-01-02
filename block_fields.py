"""Search stable per-field layouts on MIPS. Results require independent verification."""
from block_search import varied
from block_run import prepare,UcError,resolve,LINK
from block_campaign import save
from pathlib import Path
import csv,gc,json,multiprocessing as mp,time,sys

def init(root):
    global data
    data=resolve(root)

def worker(job):
    k,phase,end=job
    roots,nodes,graph,_,_,closed=data
    idx=roots[k]['id']
    if k not in closed:return idx,None
    for n in range(32):
        if time.monotonic()>=end:break
        v=phase*32+n
        mode=0x200000+((v//8)<<8)+(v%8)*32+((0,8,16,24,4,12,20,30)[(v+v//8)%8])
        try:
            def run(seeds):return prepare(k,nodes,graph,unit=idx,mode=mode,seeds=seeds)
            if not varied(run([0,1,2,3,811,812,813,814])):continue
            if varied(run(None)) and varied(run(list(range(4000,4128))+list(range(4811,4939)))):
                return idx,mode
        except (ValueError,UcError):pass
    gc.collect()
    return idx,None

def search(root,minutes,workers):
    end=time.monotonic()+minutes*60
    dest=LINK/'fields'
    dest.mkdir(parents=True,exist_ok=True)
    with (LINK/'block01.csv').open() as f:
        pending={r['id']:(r['source'],int(r['address'])) for r in csv.DictReader(f)
                 if r['status'] in ('constant','reference','partial')}
    found={}
    with mp.Pool(workers,init,(root,)) as pool:
        for phase in range(1024):
            if not pending or time.monotonic()>=end:break
            for idx,mode in pool.imap_unordered(worker,[(k,phase,end) for k in pending.values()]):
                if mode is None:continue
                found[idx]=mode
                pending.pop(idx)
                save(dest,'winners.json',found)
            print(phase,'found',len(found),'remaining',len(pending),flush=True)

if __name__=='__main__':search(Path(sys.argv[1]),float(sys.argv[2]),int(sys.argv[3]))
