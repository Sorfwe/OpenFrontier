"""Compare captured FlushCache request sequences against compiled C, separately from credit."""
import json,struct,sys
from pathlib import Path
from block_graph import BOOT,LINK
from block_run import prepare
from block_campaign import check
from block_cache import ADDRESS,STUB,kernel,Replay,body,checked
from pcsx2_reloc import compile_image
from pcsx2_capture import PRIVATE
from wide_c import h,digest,recover


def run(root,zig):
    count=0
    for path in PRIVATE.glob('*/ee.bin'):
        data=path.read_bytes()
        if digest(data)==path.parent.name and checked(data):count+=1
    if not count:raise ValueError('no matching kernel')
    _,base,text=h.boot(root/BOOT)
    stub=text[ADDRESS-base:ADDRESS-base+16]
    if digest(stub)!=STUB:raise ValueError('wrapper mismatch')
    machine=Replay(kernel())
    for mode,expected in enumerate((320,256,514,770)):
        trace,regs=machine.run(mode)
        if (len(trace)!=expected*3 or regs!={1:1,2:2,8:4096 if mode<2 else 8192,9:0}):
            raise ValueError('unexpected register effects')
    # Synthetic wrapper passes through the argument and preserves its own ra.
    src=struct.pack('<8I',0x27bdfff0,0xffbf0000,0x0c000000|(ADDRESS>>2),0,
                    0xdfbf0000,0x27bd0010,0x03e00008,0)
    start=('synthetic',4096)
    callee=(BOOT,ADDRESS)
    code,slots,calls=recover(0,src,4096,ee_product=True,allow_loops=True,extended=True)
    if calls!={2:ADDRESS}:raise ValueError('test wrapper')
    nodes={start:(0,src,code,slots),callee:(1,stub,body(),set())}
    graph={start:{2:callee},callee:{}}
    bundle=({start:{'id':'1'}},nodes,graph,{},[],set(nodes))
    binary=compile_image(bundle,zig)
    dest=LINK/'cache'
    dest.mkdir(exist_ok=True)
    result=prepare(start,nodes,graph,mode=0x100001)
    outcome=check([['1',*result]],dest,binary)
    if outcome!={'1':'constant'}:raise ValueError(outcome)
    print(count,'matching captures, 256 equal traces with constant output, zero new coverage')

if __name__=='__main__':run(Path(sys.argv[1]),Path(sys.argv[2]))
