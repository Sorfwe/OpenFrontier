"""Resolve the frozen first block, retaining only closed acyclic dependency sets for linking."""
from collections import Counter,deque
from pathlib import Path
from struct import unpack_from,iter_unpack
import csv,sys,json
from wide_c import recover,WIDE,h,digest
from rel_sample import local_targets
from block_helpers import FILL_HASH,fill_body
import block_seek as seek
import block_strings as strings
import block_cache as cache
import block_services as services
import block_close as close
import block_virtual as virtual

EXTENDED=True
LINK=WIDE.parent/'links01'
CAP=STRIDE=8192
BOOT=h.TARGET


def imports(data):
    head=unpack_from('<15I',data)
    result={}
    for site,info,add in iter_unpack('<IIi',data[head[1]:head[3]]):
        if info&255!=4:continue
        if info>>8>=head[4] or site in result:raise ValueError("bad external relocation")
        pos=unpack_from('<I',data,head[3]+12*(info>>8))[0]
        name=data[pos:data.index(b'\0',pos)].decode('ascii')
        result[site]=(name,add)
    return result


def frozen():
    with (WIDE/'verified.csv').open() as f:
        rows=list(csv.DictReader(f))
    with (WIDE.parent/'survey'/'verified.csv').open() as f:
        survey=list(csv.DictReader(f))
    if len(rows)!=2637 or len(survey)!=325:raise ValueError('unexpected cohort')
    roots={(r['source'],int(r['address'])):r for r in rows if int(r['calls'])}
    if len(roots)!=1945 or sum(int(r['calls']) for r in roots.values())!=4067:
        raise ValueError('wrong block')
    return roots


def closure(graph,*,recursive=False):
    if recursive:
        # Mutually recursive bodies are linkable only when all outgoing
        # targets exist. Dynamic termination is checked separately.
        closed=set(graph)
        while True:
            bad={k for k in closed if any(t not in closed for t in graph[k].values())}
            if not bad:return closed
            closed-=bad
    closed=set()
    while True:
        ready={key for key,edges in graph.items() if key not in closed and all(t in closed for t in edges.values())}
        if not ready:return closed
        closed.update(ready)


def procedure_size(data,off,limit):
    # Extend past early returns only if a forward branch reaches the next code.
    furthest=-1
    for j in range(0,min(CAP-4 if EXTENDED else CAP,limit-7),4):
        w,=unpack_from('<I',data,off+j)
        op=w>>26
        if op in (4,5,6,7,20,21,22,23) or (op==1 and (w>>16)&31 in (0,1,2,3)) or (op==17 and (w>>21)&31==8):
            furthest=max(furthest,j+4+4*(((w&65535)^32768)-32768))
        if w==0x03e00008 and furthest<=j:
            return j+8
    return None


def resolve(root):
    from pcsx2_reloc import fixups
    import block_switch
    import block_optional
    tags={}
    names,start,text=h.boot(root/BOOT)
    images={BOOT:text}
    tables={BOOT:{}}
    local={}
    limits={BOOT:start+len(text)}
    roots=frozen()
    for src in sorted({s for s,_ in roots}-{BOOT}):
        data=images[src]=(root/src).read_bytes()
        tables[src]=imports(data)
        limits[src]=unpack_from('<15I',data)[1]
        local[src]=set(local_targets(data))
    queue=deque(roots)
    nodes={}
    graph={}
    failed={}
    edges=[]
    while queue:
        k=src,a=queue.popleft()
        if k in failed or k in nodes:continue
        off=a-(start if src==BOOT else 0)
        if off<0 or a>=limits[src] or a%4:
            failed[k]='outside code';continue
        data=images[src]
        if k in roots:
            n=int(roots[k]['size'])
        else:
            n=procedure_size(data,off,limits[src]-a)
            if not n:
                failed[k]='no bounded return';continue
        body=data[off:off+n]
        if k in roots and digest(body)!=roots[k]['sha256']:raise ValueError('wrong input')
        try:
            if src==virtual.MODULE and a in virtual.SIGNATURES and virtual.available():
                code,skip,calls=virtual.decode(len(nodes),k,body)
            elif k==(BOOT,close.WRAPPER) and digest(body)==close.WRAPPER_HASH:
                code,skip,calls=close.decode(len(nodes),body)
            elif k==(BOOT,close.BACKEND) and digest(body)!=close.BACKEND_HASH:
                raise ValueError('unexpected close backend')
            elif (src==BOOT and a in services.SPECS and digest(body)==services.SPECS[a][3]
                  and services.samples()):
                code,skip,calls=services.routine(a),set(),{}
            elif k==(BOOT,cache.ADDRESS) and digest(body)==cache.STUB and cache.kernel():
                code,skip,calls=cache.body(),set(),{}
            elif EXTENDED and digest(body)==strings.COMPARE:
                code,skip,calls=strings.compare_body(),set(),{}
            elif digest(body) in strings.HELPERS:
                code,skip,calls=strings.helper(digest(body)),set(),{}
            elif k==(BOOT,seek.READ_WRAPPER) and digest(body)==seek.READ_WRAPPER_HASH:
                code,skip,calls=seek.read_wrapper(),{3,19,20},{16:seek.READ_BACKEND}
            elif k==(BOOT,seek.READ_BACKEND) and digest(body)!=seek.READ_BACKEND_HASH:
                raise ValueError('unexpected read backend')
            elif k==(BOOT,seek.WRAPPER) and digest(body)==seek.WRAPPER_HASH:
                code,skip,calls=seek.wrapper(),{3,17},{15:seek.BACKEND}
            elif k==(BOOT,seek.BACKEND) and digest(body)==seek.BACKEND_HASH:
                code,skip,calls=seek.backend(),set(),{}
            elif digest(body)==FILL_HASH:
                code,skip,calls=fill_body(),set(),{}
            else:
                switches=None
                if src!=BOOT and any(w&0xfc1fffff==8 and w!=0x03e00008 for w, in iter_unpack('<I',body)):
                    if src not in tags:tags[src]=fixups(data)
                    switches=block_switch.decode(body,a,data,tags[src])
                code,skip,calls=recover(len(nodes),body,a,ee_product=True,allow_loops=True,extended=EXTENDED,tables=switches)
        except ValueError as e:
            if k in roots:raise
            failed[k]=str(e);continue
        if k in roots and int(roots[k]['calls'])!=len(calls):raise ValueError('skipped call')
        nodes[k]=(len(nodes),body,code,skip)
        graph[k]={}
        for j,t in calls.items():
            site=a+j*4
            sym=''
            if (k,j) in virtual.SITES:
                if t!=virtual.SITES[k,j][-1]:raise ValueError('wrong virtual target')
                target=(src,t)
                typ='virtual'
            elif site in tables[src]:
                sym,add=tables[src][site]
                target=(BOOT,names[sym]) if sym in names and not add and not t else ('unknown',-1)
                typ='import'
            else:
                target=(src,t) if src==BOOT or t in local[src] else ('unknown',-1)
                typ='boot' if src==BOOT else 'local'
            graph[k][j]=target
            if k in roots:edges.append((k,j,typ,sym,target))
            if target[0] in images:queue.append(target)
            else:failed[target]='unresolved target'
    closed=closure(graph,recursive=True)
    closed=block_optional.restrict(roots,nodes,graph,closed)
    return roots,nodes,graph,failed,edges,closed


def report(bundle):
    roots,nodes,graph,failed,edges,closed=bundle
    LINK.mkdir(parents=True,exist_ok=True)
    with (LINK/'sites.csv').open('w',newline='') as f:
        w=csv.writer(f)
        w.writerow('caller source start site kind symbol target_module destination target_status'.split())
        for k,j,typ,sym,t in edges:
            w.writerow([roots[k]['id'],k[0],hex(k[1]),hex(k[1]+4*j),typ,sym,t[0],hex(t[1]),'closed' if t in closed else failed.get(t,'pending')])
    print('direct',len(edges),len(set(t for *_,t in edges)),Counter(typ for k,j,typ,sym,t in edges))
    print('closure',len(closed & roots.keys()),'of',len(roots),'nodes',len(nodes),'closed targets',sum(t in closed for *_,t in edges))
    print('blocked',Counter(failed.values()).most_common(14))
    print('most frequent',Counter((t,failed.get(t,'pending')) for *_,t in edges if t not in closed).most_common(6))


if __name__=='__main__':report(resolve(Path(sys.argv[1])))
