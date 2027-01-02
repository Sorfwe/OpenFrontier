"""Recover the boot pixel-mode switch from the local ELF load segment."""
from struct import unpack
from hashlib import sha256

ADDRESS=0x1dfa120
TABLE=0x1e68fe0
BODY='4b08056ecc9ea62c80dc104705cdb99e3f3a9da34a3382b479028f2693ab682a'
DATA='a0ed3290b875d5a840844021dc168efff25fcb8d6753ab145cdb17e6a6f92379'

def decode(path,body):
    from elftools.elf.elffile import ELFFile
    if sha256(body).hexdigest()!=BODY:raise ValueError('unknown pixel mode helper')
    with path.open('rb') as f:
        elf=ELFFile(f)
        seg,=[s for s in elf.iter_segments() if s['p_type']=='PT_LOAD' and
              s['p_vaddr']<=TABLE<=s['p_vaddr']+s['p_filesz']-116]
        offset=TABLE-seg['p_vaddr']
        data=seg.data()[offset:offset+116]
    if sha256(data).hexdigest()!=DATA:raise ValueError('unexpected pixel mode table')
    words=unpack('<29I',data)
    if any(t not in range(ADDRESS+40,ADDRESS+88,8) for t in words):
        raise ValueError('pixel mode branch outside helper')
    return {8:(TABLE,words)}


def exercise(root,zig):
    """Test a synthetic caller without changing the frozen coverage set."""
    from struct import pack
    from block_campaign import check
    from block_graph import BOOT,LINK,h
    from block_run import prepare
    from pcsx2_reloc import compile_image
    from wide_c import recover
    _,start,text=h.boot(root/BOOT)
    body=text[ADDRESS-start:ADDRESS-start+88]
    tables=decode(root/BOOT,body)
    code,slots,calls=recover(1,body,ADDRESS,ee_product=True,allow_loops=True,extended=True,tables=tables)
    if calls:raise ValueError('unexpected call')
    wrapper=pack('<8I',0x27bdfff0,0xffbf0000,0x0c000000|(ADDRESS>>2),0,
                 0xdfbf0000,0x27bd0010,0x03e00008,0)
    shim,spills,edges=recover(0,wrapper,4096,ee_product=True,allow_loops=True,extended=True)
    if edges!={2:ADDRESS}:raise ValueError('test wrapper')
    a=('synthetic',4096)
    b=(BOOT,ADDRESS)
    nodes={a:(0,wrapper,shim,spills),b:(1,body,code,slots)}
    graph={a:{2:b},b:{}}
    binary=compile_image(({a:{'id':'1'}},nodes,graph,{},[],set(nodes)),zig)
    result=prepare(a,nodes,graph,mode=0x100201)
    visited=set()
    for args,events,*_ in result[0]:
        mode=args[0]
        expected={4:20,8:19,16:2,24:1,32:0}.get(mode,0xffffffff)
        if events[-2]!=expected:raise ValueError('pixel mode result')
        if 4<=mode<=32:
            address=TABLE+4*(mode-4)
            if events[2:5]!=[1,4,address]:raise ValueError('table lookup')
            visited.add(address)
    if len(visited)!=29:raise ValueError('untested entry')
    dest=LINK/'pixel'
    dest.mkdir(exist_ok=True)
    if check([['1',*result]],dest,binary)!={'1':'pass'}:raise ValueError('different traces')
    print('29 entries and default path checked, 256 equal traces, no additional caller credit')


def expanded(root):
    """Link the new helper and compute the exact additional eligible set."""
    from block_graph import BOOT,resolve,closure,h
    from block_optional import restrict
    from wide_c import recover
    roots,nodes,graph,failed,edges,closed=resolve(root)
    key=(BOOT,ADDRESS)
    if failed.get(key)!='return':raise ValueError('check previous switch classification')
    _,start,text=h.boot(root/BOOT)
    body=text[ADDRESS-start:ADDRESS-start+88]
    tables=decode(root/BOOT,body)
    idx=len(nodes)
    code,slots,calls=recover(idx,body,ADDRESS,ee_product=True,allow_loops=True,extended=True,tables=tables)
    if calls:raise ValueError('unexpected switch call')
    slots.module_base=0
    nodes[key]=(idx,body,code,slots)
    graph[key]={}
    del failed[key]
    available=restrict(roots,nodes,graph,closure(graph,recursive=True))
    selected=(available-closed)&roots.keys()
    if not selected:raise ValueError('empty extension')
    return roots,nodes,graph,failed,edges,selected


def test_callers(root,zig):
    from collections import Counter
    from block_graph import LINK
    from block_campaign import check,save
    from block_run import prepare,UcError
    from pcsx2_reloc import compile_image
    from block_proof import fingerprint,verify
    import json,gc
    verify(LINK)
    stamp=fingerprint(LINK/'verification.json')
    bundle=expanded(root)
    roots,nodes,graph,_,_,selected=bundle
    dest=LINK/'pixel'/'callers'
    dest.mkdir(exist_ok=True,parents=True)
    binary=compile_image(bundle,zig)
    profiles=json.loads((LINK/'modes.json').read_text())
    status={}
    details={}
    for k in sorted(selected):
        idx=roots[k]['id']
        try:
            cases,sites,mult=prepare(k,nodes,graph,unit=idx,mode=profiles.get(idx,0))
        except (ValueError,UcError) as exc:
            status[idx]='reference'
            details[idx]=str(exc)
        else:
            row=[idx,cases,sites,mult]
            status[idx]=check([row],dest,binary)[idx]
            details.update(json.loads((dest/'diagnostics.json').read_text()))
        gc.collect()
    verify(LINK)
    if stamp!=fingerprint(LINK/'verification.json'):raise ValueError('changed build')
    save(dest,'report.json',dict(baseline=stamp,binary=fingerprint(binary),results=status,details=details))
    print(len(status),'newly linked callers',dict(Counter(status.values())))
    print('Reference stops',dict(Counter(details[i] for i in status if status[i]=='reference')))

if __name__=='__main__':
    import sys
    from pathlib import Path
    exercise(Path(sys.argv[1]),Path(sys.argv[2]))
    if '--callers' in sys.argv[3:]:test_callers(Path(sys.argv[1]),Path(sys.argv[2]))
