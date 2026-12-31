"""Find candidate objects and concrete dispatch slots. No execution is inferred."""
import struct
from pcsx2_capture import word,EE

def objects(ram,modules):
    import numpy as np
    words=np.frombuffer(ram,dtype='<u4')
    entries=np.nonzero((words>=0x100000)&(words<EE-12)&(words%4==0))[0]
    pointers=words[entries]
    tables=words[(pointers>>2)+2]
    candidates=[]
    for m in modules:
        base=m['base']
        if word(ram,base+28)!=base+m['limit']:continue
        end=word(ram,base+4)
        if not base+m['limit']<end<=EE:continue
        indices=np.flatnonzero((tables>=base+m['limit'])&(tables<=end-80)&(tables%8==0))
        for pos in indices:
            target=int(tables[pos])
            if word(ram,target) or word(ram,target+4):continue
            slots={}
            for offset in range(12,80,8):
                addr=word(ram,target+offset)
                if addr%4 or not base+48<=addr<base+m['limit']:continue
                delta=struct.unpack_from('<h',ram,target+offset-4)[0]
                slots[hex(offset)]={'offset':hex(addr-base),'adjust':delta}
            if not {'0xc','0x14','0x24','0x4c'}<=slots.keys():continue
            candidates.append(dict(module=m['module'],reference=int(entries[pos])*4,
                                   object=int(pointers[pos]),table=target,slots=slots))
    return candidates


def pool_for(ram,modules):
    items=objects(ram,modules)
    # Remove duplicates from alternate owners. Keep candidate status explicit.
    return sorted({item['object'] for item in items if item['object']<EE-65536}),items
