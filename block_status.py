"""Block 01 integration status. Never award new coverage for dependencies."""
from collections import Counter
from pathlib import Path
import csv,json,sys
from block_graph import LINK,resolve,digest
from block_link import linked_source,reachable

FROZEN='5f1896b04e2a1acd2f272a8f92a568dcb879f99280a2704a24ea3112ae76383b'


def allowed(total,passed,sites,checked):
    return total==passed==1945 and sites==checked==4067


def audit(root):
    from block_proof import verify
    verify(LINK)
    bundle=resolve(root)
    roots,nodes,graph,failed,edges,closed=bundle
    signature=digest(json.dumps(sorted((k,v['sha256'],v['calls']) for k,v in roots.items())).encode())
    if signature!=FROZEN:raise ValueError('changed first block')
    if linked_source(bundle)!=(LINK/'linked.c').read_text():raise ValueError("rebuild required")
    errors=json.loads((LINK/'failures.json').read_text())
    with (LINK/'chains.csv').open() as f:rows=list(csv.DictReader(f))
    by_id={r['id']:r for r in rows}
    if (len(by_id)!=len(rows) or set(errors)&set(by_id)
            or set(errors)|set(by_id)!={v['id'] for k,v in roots.items() if k in closed}):
        raise ValueError("missing or repeated chain")
    from block_runtime import runtime_inventory
    runtime=runtime_inventory(root,bundle)
    verified=set()
    reasons=Counter()
    pending=Counter()
    with (LINK/'block01.csv').open('w',newline='') as f:
        out=csv.writer(f)
        out.writerow('id source address calls status reason'.split())
        for key,r in roots.items():
            idx=r['id']
            reason=''
            if key not in closed:
                status='dependency'
                leaves={t for k in reachable({**graph,**{u:{} for u in failed}},[key]) if k in graph
                        for t in graph[k].values() if t in failed}
                pending.update(leaves)
                reason=' '.join(sorted({failed[t] for t in leaves})) or 'cycle'
            elif idx in errors:
                status='reference'
                reason=errors[idx]
            else:
                row=by_id[idx]
                status=row['status']
                if status=='pass':
                    count=sum(len(graph[k]) for k in reachable(graph,[key]))
                    if int(row['cases'])!=256 or int(row['sites'])!=count or min(int(row[k]) for k in ('distinct0','distinct811'))<2:
                        raise ValueError('insufficient trace evidence')
                    verified.add(key)
            reasons[status]+=1
            out.writerow([idx,*key,r['calls'],status,reason])
    with (LINK/'dependencies.csv').open('w',newline='') as f:
        w=csv.writer(f)
        w.writerow('source address affected_roots obstacle'.split())
        for t,n in sorted(pending.items(),key=lambda kv:(-kv[1],kv[0])):
            w.writerow([t[0],hex(t[1]),n,failed[t]])
    sites=sum(k in verified for k,j,typ,sym,t in edges)
    total=len(roots)
    status=dict(runtime=runtime,total=total,passed=len(verified),pending=total-len(verified),sites=len(edges),
                checked=sites,classification=dict(reasons),next_block=allowed(total,len(verified),len(edges),sites))
    (LINK/'status.json').write_text(json.dumps(status,indent=2))
    return status


if __name__=='__main__':print(audit(Path(sys.argv[1])))
