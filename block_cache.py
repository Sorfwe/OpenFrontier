"""Validate an EE kernel dispatch path and replay cache operations in isolation."""
from functools import lru_cache
from hashlib import sha256
from struct import unpack_from,pack_into
from pcsx2_capture import PRIVATE,EE

ADDRESS=0x1e338a0
STUB='5981c1e46292010b462c1aa96986db0e142b6d8d72e68d4ed765af16db6ee74f'
ENTRY=0x2a40
RANGES=[
    (0x180,0x1a8,'b2061b6a1c8d730c91e54ed91659264240de0dda1ca18656d7d6b767101aea71'),
    (0x280,0x32c,'42ed896c825064c3017ec079066da7ca2c1b4956ffca35a605845234467b951e'),
    (ENTRY,0x2b40,'a88f1a1eb783b69b2b6c258c1db37ab1fc68ee85a3af72f5370dd5c2c0efaadc')]

def checked(ram):
    if len(ram)!=EE:return False
    if not all(sha256(ram[a:b]).hexdigest()==h for a,b,h in RANGES):return False
    if sha256(ram[ADDRESS:ADDRESS+16]).hexdigest()!=STUB:return False
    return (unpack_from('<I',ram,0x15340+8*4)[0]==0x80000280 and
            unpack_from('<I',ram,0x14f40+100*4)[0]==0x80000000+ENTRY)


@lru_cache(1)
def kernel():
    for path in sorted(PRIVATE.glob('*/ee.bin')):
        if path.stat().st_size!=EE:continue
        ram=path.read_bytes()
        if checked(ram) and sha256(ram).hexdigest()==path.parent.name:return ram[ENTRY:0x2b40]
    return None


class Replay:
    """Execute the actual captured handler with barriers and cache requests observed."""
    def __init__(self,code):
        from unicorn import Uc,UC_ARCH_MIPS,UC_MODE_MIPS64,UC_HOOK_CODE
        from unicorn.mips_const import UC_CPU_MIPS64_5KF,UC_MIPS_REG_0
        if not code or sha256(code).hexdigest()!=RANGES[-1][-1]:raise ValueError('missing matching kernel')
        self.base=UC_MIPS_REG_0
        vm=self.vm=Uc(UC_ARCH_MIPS,UC_MODE_MIPS64)
        vm.ctl_set_cpu_model(UC_CPU_MIPS64_5KF)
        vm.mem_map(0x2000,8192)
        self.ops={}
        body=bytearray(code)
        for i in range(0,len(body),4):
            word=unpack_from('<I',body,i)[0]
            if word>>26==47:
                self.ops[ENTRY+i]=(word>>16&31,word>>21&31,word&65535)
            elif word in (0xf,0x40f):
                self.ops[ENTRY+i]=(32+(word>>10),0,0)
            else:continue
            pack_into('<I',body,i,0)
        vm.mem_write(ENTRY,bytes(body))
        vm.hook_add(UC_HOOK_CODE,self.observe,begin=ENTRY,end=0x2b3f)
        self.initial=vm.context_save()

    def observe(self,vm,pc,size,_):
        if pc in self.ops:
            op,reg,delta=self.ops[pc]
            self.trace.extend((5,op,(vm.reg_read(self.base+reg)+delta)&0xffffffff))

    def run(self,mode):
        from unicorn.mips_const import UC_MIPS_REG_PC
        vm=self.vm
        vm.context_restore(self.initial)
        vm.reg_write(self.base+4,mode)
        vm.reg_write(self.base+29,0x3ff0)
        vm.reg_write(self.base+31,0x3000)
        self.trace=[]
        vm.emu_start(ENTRY,0x3000,count=4096)
        if vm.reg_read(UC_MIPS_REG_PC)!=0x3000 or vm.reg_read(self.base+29)!=0x3ff0:
            raise ValueError('unfinished kernel call')
        return self.trace,{j:vm.reg_read(self.base+j) for j in (1,2,8,9)}


def body():
    # Keep the standard three-line prologue used by the direct linker.
    return """void flush(void) {
    Word value;
    float answer;
    tmp=1; value=2; second=400; upper1=upper2=upper3=0;
    if (upper4 || a!=2) {
        Word which=(!upper4 && !a) ? 20 : 22;
        for (arg4=0;arg4<4096;arg4+=64) {
            cacheEvent(32,0);
            cacheEvent(which,arg4);
            if (which==20) cacheEvent(32,0);
            cacheEvent(which,arg4+1);
            cacheEvent(32,0);
        }
    }
    if (upper4 || a>=2) {
        for (arg4=0;arg4<8192;arg4+=64) {
            cacheEvent(33,0);
            cacheEvent(7,arg4);
            cacheEvent(7,arg4+1);
            cacheEvent(33,0);
        }
        cacheEvent(12,0);
        cacheEvent(33,0);
    }
    arg5=upper8=upper9=0;
}"""
