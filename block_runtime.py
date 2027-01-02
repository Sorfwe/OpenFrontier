"""Inventory actual unresolved runtime boundaries, separately from coverage."""
import csv
from collections import Counter
from block_graph import BOOT,LINK,h
from block_link import reachable

def runtime_inventory(root,bundle):
    roots,nodes,graph,failed,edges,closed=bundle
    symbols,base,text=h.boot(root/BOOT)
    name={addr:n for n,addr in symbols.items()}
    full={**graph,**dict.fromkeys(failed,{})}
    freq=Counter()
    examples={}
    groups=Counter()
    for k in roots.keys()-closed:
        targets={t for t in reachable(full,[k]) if failed.get(t) in ('jalr','syscall')}
        freq.update(targets)
        for t in targets:examples[t]=min(examples.get(t,100000),int(roots[k]['id']))
        if targets:
            groups['affected']+=1
            groups.update({failed[t] for t in targets})
    with (LINK/'runtime.csv').open('w',newline='') as f:
        w=csv.writer(f)
        w.writerow('source address symbol boundary affected_roots example_root'.split())
        for t,count in sorted(freq.items(),key=lambda pair:(-pair[1],pair[0])):
            example=examples[t]
            w.writerow([t[0],hex(t[1]),name.get(t[1],'') if t[0]==BOOT else '',failed[t],count,example])
    return dict(groups)
