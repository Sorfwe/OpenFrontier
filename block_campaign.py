"""Extended differential tests. No test result is credited by this script."""
from block_graph import resolve,LINK
from block_link import reachable,linked_source
from block_run import prepare,UcError
from block_search import varied
from pathlib import Path
import csv,json,sys,gc,subprocess,time,hashlib,os

def attempt(bundle,k,mode,base,short=False):
    roots,nodes,graph,_,_,_=bundle
    ident=roots[k]['id']
    count=8 if short else 128
    seeds=[base+j+i for j in (0,811) for i in range(count)]
    try:
        row=prepare(k,nodes,graph,unit=ident,mode=mode,seeds=seeds)
        if short:return varied(row)
        return [ident,*row,base]
    except (ValueError,UcError):return None


def check(rows,dest,binary=None):
    if not rows:return {}
    with (dest/'original.jsonl').open('w') as f:
        for r in rows:f.write(json.dumps(r,separators=(',',':'))+'\n')
    subprocess.run(['node','block_verify.js',str(dest),str(binary or LINK/'linked.wasm')],stdout=subprocess.DEVNULL,check=True)
    with (dest/'chains.csv').open() as f:
        results={row['id']:row['status'] for row in csv.DictReader(f)}
    if set(results)!={r[0] for r in rows}:raise ValueError('lost rows')
    return results


def save(dest,name,content):
    path=dest/name
    tmp=path.with_suffix('.tmp')
    tmp.write_text(json.dumps(content,sort_keys=True,indent=2))
    tmp.replace(path)


def campaign(root,minutes):
    deadline=time.monotonic()+60*minutes
    bundle=resolve(root)
    roots,nodes,graph,_,_,closed=bundle
    binary=LINK/'linked.wasm'
    if linked_source(bundle)!=(LINK/'linked.c').read_text():raise ValueError('build before campaign')
    build=hashlib.sha256(binary.read_bytes()).hexdigest()
    dest=LINK/'campaign'
    dest.mkdir(exist_ok=True)
    with (LINK/'chains.csv').open() as f:status={r['id']:r['status'] for r in csv.DictReader(f)}
    modes=json.loads((LINK/'modes.json').read_text())
    keys={roots[k]['id']:k for k in sorted(closed&roots.keys())}
    sound={i for i,k in keys.items() if ('SCUS_975.58',0x1df2c30) in reachable(graph,[k])}
    winners={}
    attempted={}
    # Hold out new inputs for every caller that passed. Mismatches always
    # remain visible and never trigger a search for a passing substitute.
    passed=[i for i in keys if status.get(i)=='pass']
    def unchanged():
        if hashlib.sha256(binary.read_bytes()).hexdigest()!=build:raise ValueError('changed binary')
    def stress(base,ids):
        outcomes={}
        details={}
        for start in range(0,len(ids),12):
            if time.monotonic()>deadline:break
            unchanged()
            rows=[]
            for i in ids[start:start+12]:
                row=attempt(bundle,keys[i],winners.get(i,modes.get(i,0)),base)
                if row:rows.append(row)
                else:outcomes[i]='reference'
            outcomes.update(check(rows,dest))
            if rows:details.update(json.loads((dest/'diagnostics.json').read_text()))
            save(dest,'stress-'+str(base)+'.json',dict(build=build,results=outcomes,failures=details))
            gc.collect()
        print('stress',base,len(outcomes),'passed',list(outcomes.values()).count('pass'),flush=True)
    pending=[i for i in keys if status.get(i,'reference') in ('partial','constant','reference')
             and i!='2227' and len(reachable(graph,[keys[i]]))<15]
    for phase in range(128):
        if time.monotonic()>deadline:break
        if phase%6==1:stress(5000+phase*4096,passed+list(winners))
        for i in pending:
            if i in winners or i in attempted or time.monotonic()>deadline:continue
            families=(1,2,3) if i in sound else (2,3,4)
            for family in families:
                for fraction in (31,14,24,6,20,10):
                    mode=family*131072+phase*32+fraction
                    if not attempt(bundle,keys[i],mode,0,True):continue
                    row=attempt(bundle,keys[i],mode,0)
                    if not row or not varied(row[1:4]):continue
                    unchanged()
                    outcome=check([row],dest)[i]
                    attempted[i]=[mode,outcome]
                    if outcome=='pass':
                        extra=attempt(bundle,keys[i],mode,2000)
                        result=check([extra],dest)[i] if extra else 'reference'
                        attempted[i].append(result)
                        if result=='pass':winners[i]=mode
                    save(dest,'attempts.json',attempted)
                    save(dest,'winners.json',winners)
                    break
                if i in attempted:break
            gc.collect()
        print('phase',phase,'new',len(winners),'tested',len(attempted),flush=True)
    print('done',len(winners),flush=True)


if __name__=='__main__':campaign(Path(sys.argv[1]),float(sys.argv[2]))
