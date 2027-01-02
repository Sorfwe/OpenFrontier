"""Group unresolved callers by the next reproducible failure. Never changes credit."""
import csv,json,sys
from collections import Counter,defaultdict
from pathlib import Path
from block_graph import LINK,BOOT,resolve,h
from block_proof import verify,fingerprint
from block_link import reachable,linked_source
from block_campaign import save


def rank(groups):
    counts=Counter()
    solo=Counter()
    examples=defaultdict(list)
    for key,targets in groups.items():
        distinct=set(targets)
        counts.update(distinct)
        if len(distinct)==1:solo.update(distinct)
        for target in distinct:examples[target].append((len(distinct),int(key)))
    return [(t,counts[t],solo[t],[i for _,i in sorted(examples[t])[:3]]) for t in
            sorted(counts,key=lambda t:(-solo[t],-counts[t],t))]


def queue(root):
    verify(LINK)
    signature=fingerprint(LINK/'verification.json')
    bundle=resolve(root)
    if linked_source(bundle)!=(LINK/'linked.c').read_text():raise ValueError('rebuild needed')
    roots,nodes,graph,failed,edges,closed=bundle
    with (LINK/'block01.csv').open() as stream:rows=list(csv.DictReader(stream))
    with (LINK/'chains.csv').open() as stream:chains={r['id']:r['status'] for r in csv.DictReader(stream)}
    errors=json.loads((LINK/'failures.json').read_text())
    diagnostics=json.loads((LINK/'diagnostics.json').read_text())
    ids={v['id']:k for k,v in roots.items()}
    if len(rows)!=len(ids) or {v['id'] for v in rows}!=ids.keys():raise ValueError('wrong caller set')
    full={**graph,**dict.fromkeys(failed,{})}
    deps={}
    absent={}
    work=[]
    tally=Counter()
    symbols={a:name for name,a in h.boot(root/BOOT)[0].items()}
    from block_graph import STRIDE
    sites={nodes[k][0]*(STRIDE//4)+j:(k[0],k[1]+4*j) for k in graph for j in graph[k]}
    for row in sorted(rows,key=lambda x:int(x['id'])):
        i=row['id']
        k=ids[i]
        status='dependency' if k not in closed else 'reference' if i in errors else chains[i]
        if row['status']!=status:raise ValueError('rerun block_status.py')
        tally[status]+=1
        if status=='pass':continue
        reason=''
        targets=set()
        if status=='dependency':
            targets=reachable(full,[k])&failed.keys()
            deps[i]=targets
            reason=' '.join(sorted({failed[t] for t in targets})) or 'unproven callback constraint'
        elif status=='partial':
            targets={sites[s] for batch in diagnostics[i]['absent'] for s in batch}
            absent[i]=targets
            reason='missing calls'
        elif status=='reference':reason=errors[i]
        elif status=='constant':reason='no effect variation'
        else:reason='first seed '+str(diagnostics[i]['seed'])
        work.append([i,k[0],hex(k[1]),status,reason,len(targets),
                     ' '.join(f'{m}+{p:#x}' for m,p in sorted(targets))])
    summary=json.loads((LINK/'status.json').read_text())
    if dict(tally)!=summary['classification'] or len(work)!=summary['pending']:
        raise ValueError('stale classification')
    def describe(t,n,s,items,kind):
        module,address=t
        return dict(module=module,address=hex(address),symbol=symbols.get(address,'') if module==BOOT else '',
                    reason=failed[t] if kind=='dependency' else 'unvisited site',
                    callers=n,sole_reported_obstacle=s,examples=items)
    report=dict(callers=summary['total'],passed=summary['passed'],pending=len(work),
                direct_sites=summary['sites'],tested_sites=summary['checked'],
                breakdown=dict(tally),dependencies=[describe(*v,'dependency') for v in rank(deps)[:12]],
                missing_sites=[describe(*v,'partial') for v in rank(absent)[:12]])
    verify(LINK)
    if fingerprint(LINK/'verification.json')!=signature:raise ValueError('changed verification')
    with (LINK/'pending.csv').open('w',newline='') as stream:
        out=csv.writer(stream)
        out.writerow('id module offset status reason count targets'.split())
        out.writerows(work)
    save(LINK,'queue.json',report)
    print('pending',len(work),'directly blocked by a single known target',sum(len(v)==1 for v in deps.values()))
    for v in report['dependencies'][:5]:print(v)

if __name__=='__main__':queue(Path(sys.argv[1]))
