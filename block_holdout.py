"""Recheck all credited chains on independent inputs. Never select new profiles."""
import argparse,csv,gc,json
from collections import Counter
from pathlib import Path
from block_graph import LINK,resolve
from block_link import linked_source
from block_campaign import attempt,check,save
from block_proof import verify,fingerprint

def probe(root,seeds):
    verify(LINK)
    signature=fingerprint(LINK/'verification.json')
    bundle=resolve(root)
    if linked_source(bundle)!=(LINK/'linked.c').read_text():
        raise ValueError('stale build')
    modes=json.loads((LINK/'modes.json').read_text())
    with (LINK/'chains.csv').open() as f:
        ids={r['id'] for r in csv.DictReader(f) if r['status']=='pass'}
    keys={r['id']:k for k,r in bundle[0].items() if r['id'] in ids}
    if ids!=keys.keys() or not ids:raise ValueError('invalid caller list')
    dest=LINK/'holdout'/signature
    dest.mkdir(parents=True,exist_ok=True)
    for base in seeds:
        scratch=dest/('batch-'+str(base))
        scratch.mkdir(exist_ok=True)
        results={}
        failures={}
        rows=[]
        for idx in sorted(ids):
            row=attempt(bundle,keys[idx],modes.get(idx,0),base)
            if row:rows.append(row)
            else:results[idx]='reference'
            if len(rows)==16 or len(rows)+len(results)==len(ids):
                if rows:
                    results.update(check(rows,scratch))
                    failures.update(json.loads((scratch/'diagnostics.json').read_text()))
                    rows.clear()
                    gc.collect()
        verify(LINK)
        if signature!=fingerprint(LINK/'verification.json') or ids!=results.keys():
            raise ValueError('changed run or missing callers')
        save(dest,str(base)+'.json',dict(seed=base,verification=signature,results=results,failures=failures))
        print(base,dict(Counter(results.values())),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('seeds',type=int,nargs='+')
    args=parser.parse_args()
    if any(x<939 or x>10000000 for x in args.seeds):parser.error('seed outside holdout range')
    probe(args.root,args.seeds)
