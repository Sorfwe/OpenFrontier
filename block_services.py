"""Isolated execution of selected scheduler operations on a captured EE kernel."""
from functools import lru_cache
from hashlib import sha256
from struct import unpack_from,pack
from block_cache import checked
from pcsx2_capture import PRIVATE,EE

THREAD=0x1e33510
WAIT=0x1e33660
POLL=0x1e33670
CURRENT=0x155ac
TABLE=0x1f240
SPECS={
    THREAD:(47,0x4540,0x4550,
        'c112eedc7463dfca16594f740970e0f84669f28330e309d1bcdb21e1a43a05aa',
        '64f16a11342cfe4eb36645a659e0b39329de437fd19a370ee6c706e1ffdb9f83'),
    WAIT:(68,0x4cf0,0x4dbc,
        '9b10a1be68e962ca43e5a42fb7ceae3ccf7abef57cb030eba9bebcf10aa0bd4c',
        '405a3b63ff9980d2a59ece2bb6e10d2fc5bda2f1c6b79051f51ed2096329c672'),
    POLL:(69,0x4dc0,0x4df8,
        '17d11659b5652ae322bc89fb5f456f39b651b78972606584e9606d3a48eef5b3',
        '22f88b728732a75c168b01c7e986c9179faacdb1bee17223710b2e06b55d69cd')
}

def valid(ram):
    if not checked(ram):return False
    for addr,(number,start,end,stub,code) in SPECS.items():
        entry=0x3440 if addr==WAIT else start
        if unpack_from('<I',ram,0x14f40+number*4)[0]!=0x80000000+entry:return False
        if sha256(ram[addr:addr+16]).hexdigest()!=stub or sha256(ram[start:end]).hexdigest()!=code:return False
    return sha256(ram[0x3440:0x34c0]).hexdigest()=='10175be8b1700aa47c0609cc037fb3a6518978f74a352d0d735c15dc10717e2a'


@lru_cache(1)
def samples():
    result=[]
    for p in sorted(PRIVATE.glob('*/ee.bin')):
        if p.stat().st_size!=EE:continue
        data=p.read_bytes()
        if sha256(data).hexdigest()==p.parent.name and valid(data):
            result.append(data[:0x22000])
    return result


class Scheduler:
    """Run the kernel routine. Do not simulate completion of a blocked thread."""
    def __init__(self):
        from unicorn import Uc,UC_ARCH_MIPS,UC_MODE_MIPS64,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
        from unicorn.mips_const import UC_CPU_MIPS64_5KF,UC_MIPS_REG_0
        self.base=UC_MIPS_REG_0
        data=samples()
        if not data:raise ValueError('no compatible scheduler image')
        vm=self.vm=Uc(UC_ARCH_MIPS,UC_MODE_MIPS64)
        vm.ctl_set_cpu_model(UC_CPU_MIPS64_5KF)
        vm.mem_map(0x4000,4096)
        vm.mem_map(0x15000,4096)
        vm.mem_map(0x1f000,0x3000)
        vm.mem_map(0x2f000,4096)
        for _,start,end,_,_ in SPECS.values():vm.mem_write(start,data[0][start:end])
        vm.reg_write(self.base+31,0x5000)
        vm.reg_write(self.base+29,0x30000)
        self.initial=vm.context_save()
        def block(cpu,pc,size,_):
            raise ValueError('semaphore would block')
        def read(cpu,op,address,width,value,_):
            if address>=0x2f000:return
            if width!=4 or address!=self.expected:raise ValueError('scheduler read')
            self.accesses.append((1,address,int.from_bytes(cpu.mem_read(address,4),'little')))
        def write(cpu,op,address,width,value,_):
            if address>=0x2f000:return
            if width!=4 or address!=self.expected:raise ValueError('scheduler write')
            self.accesses.append((2,address,value&0xffffffff))
        vm.hook_add(UC_HOOK_CODE,block,begin=0x4d4c,end=0x4d4c)
        vm.hook_add(UC_HOOK_MEM_READ,read,begin=0x15000,end=0x21fff)
        vm.hook_add(UC_HOOK_MEM_WRITE,write,begin=0x15000,end=0x21fff)

    def run(self,addr,arg,load):
        from unicorn.mips_const import UC_MIPS_REG_PC
        vm=self.vm
        self.accesses=[]
        vm.context_restore(self.initial)
        vm.reg_write(self.base+4,arg)
        number,start,end,_,_=SPECS[addr]
        vm.reg_write(self.base+3,number*4)
        self.expected=CURRENT if addr==THREAD else TABLE+32*arg+4 if arg<256 else None
        if self.expected is not None:vm.mem_write(self.expected,pack('<I',load(self.expected)))
        vm.emu_start(start,0x5000,count=80)
        if vm.reg_read(UC_MIPS_REG_PC)!=0x5000 or vm.reg_read(self.base+29)!=0x30000:
            raise ValueError('scheduler return')
        # Wait restores the user context with only the result register changed.
        regs={2:vm.reg_read(self.base+2)}
        if addr!=WAIT:regs[3]=vm.reg_read(self.base+3)
        if addr==POLL and arg<256:regs[5]=vm.reg_read(self.base+5)
        return self.accesses,regs


def routine(addr):
    prologue='void scheduler(void) {\n    Word value;\n    float answer;\n'
    if addr==THREAD:
        code='    value=read32(0x155acu); second=188; upper3=0;'
    else:
        code="""    value=~0u;
    if (!upper4 && a<256) {
        Word loc=0x1f244u+32*a;
        Word count=read32(loc);
        if ((Int)count>0) {
            write32(loc,count-1);
            value=a;
        }
"""
        if addr==WAIT:code+='        if (!count) __builtin_trap();\n    }'
        else:code+="""        second=count-1; b=0x80000000u+loc-4; upper5=~0u;
    } else second=a<<5;
    upper3=(Word)((Int)second>>31);"""
    return prologue+code+'\n    upper2=(Word)((Int)value>>31);\n}'


def fixture(unit,seed,args,initial):
    initial[CURRENT]=seed%16
    if unit in ('2398','2721','2722','2768','2769'):
        handle=seed%256 if seed%7 else 256
        if unit=='2398':initial[0x1e40000-108]=handle
        else:args[1]=handle
        if unit in ('2722','2769'):args[2]=seed%2
        if handle<256:initial[TABLE+handle*32+4]=0xffffffff if seed%5==0 else 1+seed%4
