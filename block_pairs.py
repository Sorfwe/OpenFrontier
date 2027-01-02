"""Find complementary guest inputs for uncovered branches. Keep verification separate."""
from pathlib import Path
from block_campaign import attempt,save,check
from block_search import varied
from block_graph import LINK,resolve
from block_link import reachable,linked_source
from block_run import prepare,UcError
import time,json,csv,gc,sys


def features(cases):
    sites=set()
    effects=set()
    for case in cases:
        events=case[1]
        i=0
        effect=[]
        while i<len(events):
            tag=events[i]
            width={1:4,2:4,3:2,4:3,5:3}[tag]
            if tag==3:sites.add(events[i+1])
            if tag in (2,4):effect+=events[i:i+width]
            i+=width
        effects.add(tuple(effect))
    return frozenset(sites),effects


def profiles(batch):
    if batch==0:
        yield 0
        for mask in (4,2,1,8,3,6,12,16,7,14,15,24,32,48,64,128,255):
            for family in (0,5,6,2,3,4,1,7):yield 0x100000+256*family+mask
    else:
        for variant in range(4*(batch-1),4*batch):
            for family in (0,2,1,3,4):
                for fraction in (4,10,16,22,28,31):
                    yield 131072*family+32*variant+fraction


def main(root,minutes):
    until=time.monotonic()+minutes*60
    bundle=resolve(root)
    if linked_source(bundle)!=(LINK/'linked.c').read_text():raise ValueError('build mismatch')
    r,n,g,_,_,c=bundle
    keys={r[k]['id']:k for k in sorted(c&r.keys())}
    dest=LINK/'pairs'
    dest.mkdir(exist_ok=True)
    with (LINK/'block01.csv').open() as f:
        pending=[v['id'] for v in csv.DictReader(f) if v['status'] in ('constant','reference','partial')
                 and len(reachable(g,[keys[v['id']]]))<=14]
    seen={i:{} for i in pending}
    tested={}
    winners={}
    for batch in range(128):
        for i in pending:
            if time.monotonic()>=until:return
            if i in tested:continue
            k=keys[i]
            for mode in profiles(batch):
                if time.monotonic()>=until:return
                try:
                    sample,required,_=prepare(k,n,g,unit=i,mode=mode,seeds=[0,1,2,3])
                except (ValueError,UcError):continue
                sites,effects=features(sample)
                options=[mode] if len(sites)==len(required) and len(effects)>1 else []
                for old,(prev,results) in seen[i].items():
                    if len(old|sites)==len(required) and len(effects|results)>1:
                        options.append([prev,mode])
                        break
                if sites not in seen[i] and len(effects)<5:
                    seen[i][sites]=(mode,effects)
                for spec in options:
                    if isinstance(spec,list):
                        try:
                            probe=prepare(k,n,g,unit=i,mode=spec,seeds=[0,1,8,9,811,812,819,820])
                        except (ValueError,UcError):continue
                        if not varied(probe):continue
                    elif not attempt(bundle,k,spec,0,True):continue
                    row=attempt(bundle,k,spec,0)
                    if not row or not varied(row[1:4]):continue
                    status=check([row],dest)[i]
                    tested[i]=[spec,status]
                    if status=='pass':
                        second=attempt(bundle,k,spec,10000)
                        outcome=check([second],dest)[i] if second else 'reference'
                        tested[i].append(outcome)
                        if outcome=='pass':winners[i]=spec
                    save(dest,'tested.json',tested)
                    save(dest,'winners.json',winners)
                    break
                if i in tested:break
            gc.collect()
        print(batch,'new',len(winners),'tested',len(tested),flush=True)


if __name__=='__main__':main(Path(sys.argv[1]),float(sys.argv[2]))
