"""Search for reproducible input patterns using only the MIPS reference, never C results."""
from block_run import prepare,resolve,LINK,UcError
from pathlib import Path
import csv,json,time,sys,gc,multiprocessing as mp


def varied(result):
    cases,sites,_=result
    for group in (cases[:len(cases)//2],cases[len(cases)//2:]):
        seen=set()
        effects=set()
        for case in group:
            trace=case[1]
            i=0
            output=[]
            while i<len(trace):
                tag=trace[i]
                length={1:4,2:4,3:2,4:3,5:3}[tag]
                if tag==3:seen.add(trace[i+1])
                if tag in (2,4):output.extend(trace[i:i+length])
                i+=length
            effects.add(tuple(output))
        if seen!=set(sites) or len(effects)<2:return False
    return True


def init(path):
    global bundle
    bundle=resolve(path)


def search(job):
    k,start,stop,until=job
    roots,nodes,graph,_,_,closed=bundle
    idx=roots[k]['id']
    if k not in closed:return idx,None
    for variant in range(start,stop):
        gc.collect()
        if time.time()>until:break
        for fraction in (16,24,8,28,4,20,12,30):
            mode=variant*32+fraction
            try:
                probe=prepare(k,nodes,graph,unit=idx,mode=mode,seeds=[0,1,2,3,811,812,813,814])
                if varied(probe) and varied(prepare(k,nodes,graph,unit=idx,mode=mode)):
                    return idx,mode
            except (ValueError,UcError):pass
    return idx,None


def main(path,minutes,workers):
    until=time.time()+60*minutes
    target=LINK/'candidate_modes.json'
    modes=json.loads(target.read_text()) if target.exists() else {}
    with (LINK/'block01.csv').open() as f:
        pending={r['id']:(r['source'],int(r['address'])) for r in csv.DictReader(f)
                 if r['status'] in ('reference','constant','partial') and r['id'] not in modes}
    with mp.Pool(workers,init,(path,),maxtasksperchild=120) as pool:
        for start in range(0,4096,4):
            jobs=[(k,start,start+4,until) for k in pending.values()]
            for idx,mode in pool.imap_unordered(search,jobs):
                if mode:
                    modes[idx]=mode
                    del pending[idx]
                    tmp=target.with_suffix('.tmp')
                    tmp.write_text(json.dumps(modes,indent=2,sort_keys=True))
                    tmp.replace(target)
            print(start,len(modes),'candidates',len(pending),'remaining',flush=True)
            if not pending or time.time()>=until:break


if __name__=='__main__':main(Path(sys.argv[1]),float(sys.argv[2]),int(sys.argv[3]))
