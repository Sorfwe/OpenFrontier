"""Replay the loader's local data relocations in a separate, private build."""
from struct import unpack_from,pack_into
from pathlib import Path
import hashlib,subprocess
from block_graph import BOOT,recover,LINK
from block_link import reachable,linked_source
from block_proof import fingerprint
from pcsx2_capture import word


def fixups(data):
    header=unpack_from('<15I',data)
    end,limit,pos=header[1],header[11],header[13]
    if data[:4]!=b'SNR2' or not 256<end<=pos<limit<=len(data):raise ValueError('layout')
    site=0
    locations={}
    while pos<limit:
        tag=data[pos]
        pos+=1
        if tag<4:
            if pos+4>limit:raise ValueError('truncated fixup')
            site=unpack_from('<I',data,pos)[0]
            pos+=4
            if not site:return locations
        else:site+=tag&252
        if not 60<=site<=end-4 or site%4:raise ValueError('outside module')
        locations[site]=tag&3
    raise ValueError('missing terminator')


def data_change(before,after,kind,base):
    if before>>16!=after>>16:return False
    delta=(after-before)&65535
    if kind==0 and before>>26 in (9,32,33,35,36,37,40,41,43,49,57):
        return delta==base&65535
    if kind==1 and before>>26==15:
        # Sign extension of the paired low half may carry into LUI.
        return delta in (base>>16,(base+65535)>>16)
    return False


def relocate(root,bundle,bases,ram,passed):
    roots,original,graph,failed,edges,closed=bundle
    selected={k for k in roots.keys()&closed if roots[k]['id'] in passed and
              all(t[0] in bases for t in reachable(graph,[k]))}
    tags={src:fixups((root/src).read_bytes()) for src in {k[0] for k in original}&bases.keys() if src!=BOOT}
    nodes=original.copy()
    changed={}
    rejected=set()
    for k in reachable(graph,selected):
        src,a=k
        base=bases[src]
        idx,raw,_,_=nodes[k]
        if ram[base+a:base+a+len(raw)]==raw:continue
        body=bytearray(raw)
        count=0
        try:
            for off in range(0,len(body),4):
                before=unpack_from('<I',raw,off)[0]
                after=word(ram,base+a+off)
                if before==after:continue
                if off//4 in graph[k] and before>>26==3:
                    target,t=graph[k][off//4]
                    if after==(0x0c000000|((bases[target]+t)>>2)):continue
                if not data_change(before,after,tags.get(src,{}).get(a+off),base):
                    raise ValueError('unexplained code difference')
                pack_into('<I',body,off,after)
                count+=1
            if count:
                body=bytes(body)
                import block_switch
                tables=block_switch.relocate(getattr(original[k][3],'tables',{}),ram,base)
                code,skip,calls=recover(idx,body,a+base,ee_product=True,allow_loops=True,extended=True,tables=tables)
                if tables:skip.module_base=base
                if calls.keys()!=graph[k].keys():raise ValueError('changed call graph')
                nodes[k]=(idx,body,code,skip)
                changed[k]=count
        except ValueError:rejected.add(k)
    usable={k for k in selected if not rejected.intersection(reachable(graph,[k]))}
    used=reachable(graph,usable)
    info=dict(eligible=len(selected),accepted=len(usable),data_sites=sum(changed.get(k,0) for k in used),
              changed_nodes=len(changed.keys()&used),unexplained_nodes=len(rejected))
    return (roots,nodes,graph,failed,edges,used),info


def compile_image(bundle,zig):
    text=linked_source(bundle).encode('ascii')
    dest=LINK/'relocated'/hashlib.sha256(text).hexdigest()
    dest.mkdir(parents=True,exist_ok=True)
    src=dest/'linked.c'
    obj=dest/'linked.o'
    binary=dest/'linked.wasm'
    stamp=dest/'digest.txt'
    if stamp.exists() and binary.exists() and stamp.read_text()==fingerprint(binary):return binary
    src.write_bytes(text)
    subprocess.run([zig,'cc','-target','wasm32-freestanding','-O2','-Werror','-ffp-contract=off','-c',src,'-o',obj],check=True)
    subprocess.run([zig,'wasm-ld','--no-entry','--allow-undefined',obj,'-o',binary],check=True)
    stamp.write_text(fingerprint(binary))
    return binary
