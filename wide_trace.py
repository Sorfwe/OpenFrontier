"""Capture original PS2 routine traces on synthetic inputs and replay against compiled C."""
import json, subprocess, sys, struct, gc
from concurrent.futures import ProcessPoolExecutor
from collections import Counter
from pathlib import Path
from unicorn import *
from unicorn.mips_const import *
from wide_c import WIDE,inputs,recover,digest

BASE=0x6000000
STUB=BASE+4096
END=STUB+4096
MASK=0xffffffff
FLOATS=[0.,1.,-1.,2.,0.25,0.125,4.5,8.]
def ptr(k):
    return 0x1000000+((k*0x9e3779b1)&0xfffff8)

def capture(item,amount):
    idx,row,body=item
    _,skip,calls=recover(idx,body,int(row['address']))
    vm=Uc(UC_ARCH_MIPS,UC_MODE_MIPS64)
    vm.ctl_set_cpu_model(UC_CPU_MIPS64_5KF)
    vm.reg_write(UC_MIPS_REG_CP0_STATUS,vm.reg_read(UC_MIPS_REG_CP0_STATUS)|(1<<29)|(1<<26))
    vm.mem_map(BASE,12288,UC_PROT_READ|UC_PROT_EXEC)
    code=bytearray(body)
    # Replace direct calls only. The hook sets the link and applies the stub
    # after the real delay slot, before the following instruction.
    for j in calls:
        struct.pack_into('<I',code,j*4,0)
    vm.mem_write(BASE,bytes(code))
    vm.mem_write(STUB,struct.pack("<II",0x03e00008,0)*512)
    vm.reg_write(UC_MIPS_REG_RA,END)
    vm.reg_write(UC_MIPS_REG_SP,0x3f08000)
    state=vm.context_save()

    vm.mem_map(4096,0x4000000-4096,UC_PROT_READ|UC_PROT_WRITE)
    def mem(cpu,op,addr,n,val,data):
        if not 4096<=addr<0x4000000 or addr%n:raise ValueError('address')
        if n==8:
            if (cpu.reg_read(UC_MIPS_REG_PC)-BASE)//4 not in skip:raise ValueError('spill')
            return
        if n not in (1,2,4):raise ValueError('width')
        if op==UC_MEM_WRITE:
            v=val&((1<<(8*n))-1)
            events.extend((2,n,addr,v))
            for b in range(n):ram[addr+b]=(v>>(8*b))&255
        else:

            word=ptr((addr>>2)+seed*37)

            v=0
            for b in range(n):
                v|=ram.get(addr+b,(word>>(8*((addr+b)&3)))&255)<<(8*b)
            cpu.mem_write(addr,v.to_bytes(n,'little'))
            events.extend((1,n,addr,v))

    def stub(cpu,j):
        dest=calls[j]
        ra=cpu.reg_read(UC_MIPS_REG_RA)
        if ra!=BASE+j*4+8:raise ValueError('link')
        args=[cpu.reg_read(r)&MASK for r in arg_regs[:4]+fp_regs]
        ret=ptr(seed*17+len(events))
        fp=struct.unpack('<I',struct.pack('<f',FLOATS[(seed+3)%8]))[0]
        events.extend((3,dest,*args,ret,fp))
        cpu.reg_write(UC_MIPS_REG_V0,ret)
        cpu.reg_write(UC_MIPS_REG_F0,fp)



    vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem)
    def dispatch(cpu,pc,size,data):
        nonlocal pending
        i=(pc-BASE)//4
        if not BASE<=pc<BASE+len(body):raise ValueError("escaped")
        if pending is not None and i==pending+2:
            stub(cpu,pending)
            pending=None
        if i in calls:
            pending=i
            cpu.reg_write(UC_MIPS_REG_RA,pc+8)
    vm.hook_add(UC_HOOK_CODE,dispatch)
    arg_regs=[UC_MIPS_REG_A0+i for i in range(8)]
    fp_regs=[UC_MIPS_REG_F12+i for i in range(4)]
    cases=[]
    for start in (0,811):
        for i in range(amount):
            seed=i+start
            vm.context_restore(state)
            pending=None
            events=[]
            ram={}
            args=[ptr(seed*11+j*103) for j in range(8)]

            floats=[FLOATS[(seed+j)%8] for j in range(4)]
            for r,x in zip(arg_regs,args):vm.reg_write(r,x)
            for r,x in zip(fp_regs,floats):
                vm.reg_write(r,struct.unpack('<I',struct.pack('<f',x))[0])
            vm.emu_start(BASE,END,count=512)
            if pending is not None or vm.reg_read(UC_MIPS_REG_PC)!=END or vm.reg_read(UC_MIPS_REG_SP)!=0x3f08000:
                raise ValueError('control')
            events.extend((4,vm.reg_read(UC_MIPS_REG_V0)&MASK,vm.reg_read(UC_MIPS_REG_F0)&MASK))
            cases.append([args+floats,events])
    return cases


def group(job):
    batch,items,n=job
    path=WIDE/f'run{n}_{batch}.jsonl'
    counts=Counter()
    with path.open('w') as out:
        for idx,item in enumerate(items):
            if idx%12==0:gc.collect()
            try:
                cases=capture(item,n)
                out.write(json.dumps([item[0],cases],separators=(',',':'))+'\n')
                counts['captured']+=1
            except (UcError,ValueError) as e:
                counts[str(e)]+=1
    res=subprocess.run(['node','wide_verify.js',str(path),str(WIDE/f'group{batch}.wasm'),str(n)],capture_output=True,text=True,check=True)
    print(batch,counts.most_common(3),res.stdout.strip(),flush=True)


if __name__=='__main__':
    ids=list(map(int,(WIDE/'ids.txt').read_text().split()))
    root=Path(sys.argv[1])
    n=int(sys.argv[2])
    data={i:(i,row,b) for i,row,b in inputs(root)}
    jobs=[(j//400,[data[i] for i in ids[j:j+400]],n) for j in range(0,len(ids),400)]
    with ProcessPoolExecutor(5) as pool:
        list(pool.map(group,jobs))
