"""Differential smoke tests for locally generated MIPS objects."""
import csv
import re
import sys
from collections import Counter
from functools import lru_cache
from pathlib import Path
from random import Random
from struct import pack, unpack_from
from unicorn import *
from unicorn.mips_const import *
from elftools.elf.elffile import ELFFile
from survey import OUT, digest, h

BASE, END = 0x6000000, 0x6010000
MASK = 0xffffffff
FLOATS = [0.0,1.0,-1.0,0.5,3.25,-4.5,128.0,0.125]


@lru_cache(maxsize=512)
def page(seed, addr, indirect):
    if indirect and addr < 0x3000000:
        # Synthetic object fields point to distinct aligned backing locations.
        base=0x3000000+((seed*37+(addr>>12)*17)%128)*0x10000
        return pack("<1024I",*(base+16*i for i in range(1024)))
    rng = Random((seed << 32) + addr)
    if seed%8==0:
        return bytes(4096)
    if seed%8==1:
        return pack("<I",0x3000000+seed*256)*1024
    if seed%8==2:
        return pack("<f",FLOATS[(seed//8)%8])*1024
    return rng.randbytes(4096)


def machine(code,indirect):
    vm=Uc(UC_ARCH_MIPS,UC_MODE_MIPS64)
    vm.ctl_set_cpu_model(UC_CPU_MIPS64_5KF)
    vm.reg_write(UC_MIPS_REG_CP0_STATUS,vm.reg_read(UC_MIPS_REG_CP0_STATUS)|(1<<29))
    vm.mem_map(BASE,4096,UC_PROT_EXEC|UC_PROT_READ)
    vm.mem_write(BASE,code)
    vm.mem_map(END,4096,UC_PROT_EXEC|UC_PROT_READ)
    vm.reg_write(UC_MIPS_REG_RA, END)
    vm.reg_write(UC_MIPS_REG_SP,0x3f08000)
    writes=[]
    reads=[]
    mapped=set()
    touched=set()

    def init(cpu,addr):
        p=addr&~4095
        if p<4096 or p>=0x4000000:
            raise ValueError("range")
        if p not in mapped:
            cpu.mem_map(p,4096,UC_PROT_READ|UC_PROT_WRITE)
            mapped.add(p)
        if p not in touched:
            cpu.mem_write(p,page(seed,p,indirect))
            touched.add(p)

    def fault(cpu,access,addr,n,val,data):
        init(cpu,addr)
        return True

    def access(cpu,op,addr,n,val,data):
        init(cpu,addr)
        if op==UC_MEM_WRITE:
            writes.append((addr,n,val&((1<<(8*n))-1)))
        else:
            reads.append((addr,n))

    vm.hook_add(UC_HOOK_MEM_UNMAPPED,fault)
    vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    def guard(cpu,pc,size,data):
        if not BASE<=pc<BASE+len(code):
            raise ValueError("escaped")
    vm.hook_add(UC_HOOK_CODE,guard)
    context=vm.context_save()
    seed=0

    def run(i,args,kind):
        nonlocal seed
        seed=i
        vm.context_restore(context)
        writes.clear()
        reads.clear()
        touched.clear()
        for j,x in enumerate(args):
            vm.reg_write(UC_MIPS_REG_A0+j,x if x<2**31 else x-2**32)
            fp=unpack_from("<I",pack("<f",FLOATS[(i+j)%8]))[0]
            vm.reg_write(UC_MIPS_REG_F12+j,fp)
        for p in mapped:
            init(vm,p)
        vm.emu_start(BASE,END,count=512)
        if vm.reg_read(UC_MIPS_REG_PC)!=END:
            raise ValueError("control")
        value=None
        if kind=="f32":
            value=vm.reg_read(UC_MIPS_REG_F0)&MASK
        elif kind!="void":
            bits={"s64":64,"u64":64,"u8":8,"s8":8,"u16":16,"s16":16}.get(kind,32)
            value=vm.reg_read(UC_MIPS_REG_V0)&((1<<bits)-1)
        # Only ignore ordering of disjoint stores in synthetic RAM.
        ordered=sorted(writes)
        if any(a+n>b for (a,n,_),(b,_,_) in zip(ordered,ordered[1:])):
            ordered=writes
        return value,tuple(ordered),tuple(reads)
    return run


def check(row,body,seed=0):
    d=OUT/f"{int(row['id']):03}"
    if digest(body)!=row["sha256"] or h.render(int(row["address"],16),body)!=(d/"in.s").read_text():
        raise ValueError("stale")
    with (d/"unit.o").open("rb") as f:
        obj=ELFFile(f)
        if any(obj.get_section_by_name(n) is not None for n in (".rel.text",".rela.text")):
            raise ValueError("relocations")
        compiled=obj.get_section_by_name(".text").data()
    if int(row["exact"])!=int(compiled==body):
        raise ValueError("bad exact")
    c=(d/"raw.c").read_text()
    match=re.search(r"^([\w *]+?)subject\(([^)]*)\) \{",c,re.M)
    if not match:
        raise ValueError("signature")
    kind,params=match[1].strip(),match[2].split(",")
    if len(params)>4 or kind not in ("s32","u32","s8","u8","s16","u16","void","f32") and not kind.endswith("*"):
        raise ValueError("ABI")
    indirect="**" in c
    old,new=machine(body,indirect),machine(compiled,indirect)
    outcomes=set()
    rng=Random(seed+325)
    for i in range(128):
        args=[]
        for j in range(4):
            pointer=j<len(params) and "*" in params[j]
            if pointer:
                x=0x2400000+j*0x100000+((i+seed)%32)*128
            else:
                x=[0,1,2,3,4,7,8,15,31,127,255,0x7fffffff,0x80000000,MASK,0xffff,0x12345678][(i+3*j)%16] if i<16 and not seed else rng.getrandbits(32)
            args.append(x)
        a=old(seed+i,args,kind)
        b=new(seed+i,args,kind)
        if a[:2]!=b[:2] or sorted(a[2])!=sorted(b[2]):
            raise ValueError("different")
        if any(0x3f00000<=p<0x4000000 for p,n,v in a[1]):
            raise ValueError("stack")
        if a[0] is None and not a[1]:
            raise ValueError("empty")
        outcomes.add(a[:2])
    return len(outcomes)


def main(root,seed):
    _,base,text=h.boot(root/h.TARGET)
    counts=Counter()
    @lru_cache(maxsize=5)
    def load(src):
        return (root/src).read_bytes()
    with (OUT/"build.csv").open() as inp,(OUT/f"checks{seed}.csv").open("w",newline="") as out:
        writer=csv.writer(out)
        writer.writerow(["id","status","distinct"])
        for row in csv.DictReader(inp):
            if row["strict"]!="1":
                continue
            a,n=int(row["address"],16),int(row["size"])
            src=row["source"]
            body=text[a-base:a-base+n] if src==h.TARGET else load(src)[a:a+n]
            k=0
            try:
                k=check(row,body,seed)
                status="pass"
            except (ValueError,UcError) as e:
                status=str(e)
            writer.writerow([row["id"],status,k])
            counts[status]+=1
            if sum(counts.values())%300==0:
                out.flush()
                print(counts,flush=True)
    print(counts)


if __name__=="__main__":
    main(Path(sys.argv[1]),int(sys.argv[2]))
