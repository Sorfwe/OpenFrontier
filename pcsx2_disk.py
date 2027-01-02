"""Replay captured disc dispatch in an isolated guest until the first physical read."""
import argparse,hashlib,json,struct
from pathlib import Path
from block_strings import MEMORY
from unicorn import Uc,UC_ARCH_MIPS,UC_MODE_MIPS64,UC_HOOK_CODE
from unicorn.mips_const import (UC_MIPS_REG_SP,UC_MIPS_REG_RA,UC_MIPS_REG_A0,
    UC_MIPS_REG_V0,UC_MIPS_REG_PC,UC_CPU_MIPS64_5KF)
from pcsx2_capture import PRIVATE,EE,handles,word
import block_seek as disk
from block_graph import frozen,BOOT

READ=0x1dea660
SEEK=0x1dea680
SECTOR=0x1e257f8
END=0x2000000
STACK=0x1c00000
CACHE=0x1fd50c0
COPY=0x1e2c06c
DEST=0x400000


def plan_read(sector,size,pos,count,cached):
    """Offsets are bytes, while the physical reader receives 2048-byte units."""
    if not 0<=pos<=size or not 0<=count<=0xffffffff-pos:raise ValueError('unsupported request')
    count=min(count,size-pos)
    if count==0:return None
    index,skip=divmod(pos,2048)
    first=sector+index
    if skip:
        if first!=cached:return (first,1,CACHE)
        leading=2048-skip
        if count<=leading:return None
        return (first+1,(count-leading+2047)//2048,DEST+leading)
    return first,(count+2047)//2048,DEST


def disc_check(ram,iso):
    first=word(ram,word(ram,disk.FILE)+16)
    size=word(ram,word(ram,disk.FILE)+20)
    cached=word(ram,CACHE+2048)
    iso.seek(cached*2048)
    if ram[CACHE:CACHE+2048]!=iso.read(2048):raise ValueError('cache differs from disc')
    iso.seek(first*2048)
    sector=iso.read(2048)
    if len(sector)!=2048:raise ValueError('bad sector')
    at=ram.find(sector)
    verified=0
    if at>=0 and len(set(sector))>16 and ram.find(sector,at+1)<0:
        verified=1
        while verified<size//2048 and at+(verified+1)*2048<=EE:
            if ram[at+verified*2048:at+(verified+1)*2048]!=iso.read(2048):break
            verified+=1
    return dict(file_sector=first,cached_sector=cached,cache_matches=True,
                matching_prefix_sectors=verified,base=hex(at) if verified else None)


def check(ram,roots,iso=None):
    expected=[(COPY,172,MEMORY),(READ,28,roots[BOOT,READ]['sha256']),(SEEK,28,roots[BOOT,SEEK]['sha256']),
              (disk.WRAPPER,80,disk.WRAPPER_HASH),(disk.BACKEND,280,disk.BACKEND_HASH),
              (disk.READ_WRAPPER,92,disk.READ_WRAPPER_HASH),(disk.READ_BACKEND,468,disk.READ_BACKEND_HASH)]
    if any(hashlib.sha256(ram[a:a+n]).hexdigest()!=h for a,n,h in expected):
        raise ValueError('unexpected procedure image')
    if word(ram,disk.ENTRY+4)!=65536:raise ValueError('expected backend file 0')
    size=word(ram,word(ram,disk.FILE)+20)
    if not 0<size<0x40000000:raise ValueError('unverified file length')
    vm=Uc(UC_ARCH_MIPS,UC_MODE_MIPS64)
    vm.ctl_set_cpu_model(UC_CPU_MIPS64_5KF)
    vm.mem_map(0,EE)
    vm.mem_write(0,ram)
    for a in range(disk.READ_BACKEND,disk.READ_BACKEND+468,4):
        w=word(ram,a)
        if w>>26 in (30,31):
            if w>>21&31!=29 or w>>16&31 not in range(16,24):raise ValueError('non-spill vector')
            vm.mem_write(a,struct.pack('<I',((55 if w>>26==30 else 63)<<26)|(w&0x3ffffff)))
    visited=[]
    def track(cpu,pc,n,_):
        if pc in (READ,SEEK,disk.WRAPPER,disk.BACKEND,disk.READ_WRAPPER,disk.READ_BACKEND,SECTOR):
            visited.append(pc)
        if pc==SECTOR:cpu.emu_stop()
        elif not any(a<=pc<a+length for a,length,_ in expected):raise ValueError('unverified target')
    vm.hook_add(UC_HOOK_CODE,track)
    state=vm.context_save()
    results=[]
    for addr,fd,b,c,pos,ret,after in [
        (READ,0,0x400000,0,0,0,0),(READ,0,0x400000,2048,size,0,size),
        (READ,16,0x400000,1,0,-9,0),(SEEK,0,size,0,0,size,size),
        (SEEK,0,1,1,1,2,2),(SEEK,0,-1,2,0,size-1,size-1),
        (SEEK,0,1,2,0,-22,0),(SEEK,0,-2,1,1,-22,1),
        (SEEK,0,42,3,42,42,42),(SEEK,16,1,0,0,-9,0),
        (READ,0,0x400000,2048,0,None,None)]:
        vm.context_restore(state)
        vm.mem_write(disk.FILE+4,struct.pack('<I',pos))
        vm.reg_write(UC_MIPS_REG_SP,STACK)
        vm.reg_write(UC_MIPS_REG_RA,END)
        for i,x in enumerate((fd,b,c)):vm.reg_write(UC_MIPS_REG_A0+i,x)
        visited.clear()
        vm.emu_start(addr,END,count=2048)
        route=[addr,disk.WRAPPER if addr==SEEK else disk.READ_WRAPPER]
        if not fd:route.append(disk.BACKEND if addr==SEEK else disk.READ_BACKEND)
        if ret is None:route.append(SECTOR)
        if visited!=route:raise ValueError(('dispatch',visited,route))
        if ret is not None:
            actual=(vm.reg_read(UC_MIPS_REG_PC),vm.reg_read(UC_MIPS_REG_SP),
                    vm.reg_read(UC_MIPS_REG_V0)&0xffffffff,int.from_bytes(vm.mem_read(disk.FILE+4,4),'little'))
            if actual!=(END,STACK,ret&0xffffffff,after):raise ValueError((actual,ret,after))
        results.append(dict(route=[hex(x) for x in visited],offset=pos,result=ret,position=after))
    first=word(ram,word(ram,disk.FILE)+16)
    cached=word(ram,CACHE+2048)
    probes=[]
    for pos,count in [(0,1),(0,2048),(0,2049),(0,size+512),(2048,4096),
                      (size-2048,4096),(1,95),(2047,4096),(2051,32)]:
        expected_io=plan_read(first,size,pos,count,cached)
        if not expected_io or (pos%2048 and expected_io[2]!=CACHE):continue
        vm.context_restore(state)
        vm.mem_write(disk.FILE+4,struct.pack('<I',pos))
        vm.reg_write(UC_MIPS_REG_SP,STACK)
        vm.reg_write(UC_MIPS_REG_RA,END)
        for i,x in enumerate((0,DEST,count)):vm.reg_write(UC_MIPS_REG_A0+i,x)
        visited.clear()
        vm.emu_start(READ,END,count=2048)
        observed=tuple(vm.reg_read(UC_MIPS_REG_A0+i) for i in range(3))
        if visited!=[READ,disk.READ_WRAPPER,disk.READ_BACKEND,SECTOR] or observed!=expected_io:
            raise ValueError(('physical read plan',expected_io,observed))
        probes.append(dict(position=pos,bytes=count,sector=observed[0],count=observed[1],target=observed[2]))
    # Fill the isolated cache with an explicitly supplied disc sector. PCSX2
    # is never modified. Short tails stay on memcpy's byte path.
    tails=[]
    if iso is not None:
        iso.seek(first*2048)
        data=iso.read(2048)
        if len(data)!=2048:raise ValueError('short disc read')
        vm.mem_write(CACHE,data+struct.pack('<I',first))
        for tail in (1,3,7,15,23,31):
            for count in sorted({1,tail,tail+1,tail+2049}):
                pos=2048-tail
                vm.context_restore(state)
                vm.mem_write(disk.FILE+4,struct.pack('<I',pos))
                vm.mem_write(DEST,bytes([0x5a])*32)
                vm.reg_write(UC_MIPS_REG_SP,STACK)
                vm.reg_write(UC_MIPS_REG_RA,END)
                for i,x in enumerate((0,DEST,count)):vm.reg_write(UC_MIPS_REG_A0+i,x)
                visited.clear()
                vm.emu_start(READ,END,count=2048)
                expected_io=plan_read(first,size,pos,count,first)
                if bytes(vm.mem_read(DEST,32))!=data[pos:]+bytes([0x5a])*(32-tail):
                    raise ValueError('cache copy or guard differs')
                new_pos=int.from_bytes(vm.mem_read(disk.FILE+4,4),'little')
                if new_pos!=pos+min(tail,count):raise ValueError('cache position differs')
                if expected_io:
                    args=tuple(vm.reg_read(UC_MIPS_REG_A0+i) for i in range(3))
                    if visited[-1]!=SECTOR or args!=expected_io:raise ValueError('second sector differs')
                elif vm.reg_read(UC_MIPS_REG_PC)!=END or vm.reg_read(UC_MIPS_REG_V0)!=count:
                    raise ValueError('cached return differs')
                tails.append(dict(bytes=count,copied=tail,position=new_pos,remaining=expected_io))
    return dict(length=size,cases=results,requests=probes,cache_trials=tails)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--iso',type=Path)
    args=parser.parse_args()
    roots=frozen()
    reports={}
    for p in PRIVATE.glob('*/report.json'):
        if not json.loads(p.read_text())['descriptors']:continue
        ram=p.with_name('ee.bin').read_bytes()
        if len(ram)!=EE or hashlib.sha256(ram).hexdigest()!=p.parent.name:raise ValueError('bad snapshot')
        if any(h['slot']==0 and h['read']==disk.READ_BACKEND and h['seek']==disk.BACKEND for h in handles(ram)):
            if args.iso:
                with args.iso.open('rb') as iso:
                    reports[p.parent.name]=check(ram,roots,iso)
                    reports[p.parent.name]['disc']=disc_check(ram,iso)
            else:reports[p.parent.name]=check(ram,roots)
    if not reports:raise ValueError('open disc file required')
    (PRIVATE/'disk.json').write_text(json.dumps(reports,indent=2))
    print(len(reports),'captures,',sum(len(r['cases']) for r in reports.values()),'routes, stopping before sector I/O')
    print(sum(len(r['requests']) for r in reports.values()),'sector requests')
    print(sum(len(r['cache_trials']) for r in reports.values()),'cache trials')


if __name__=='__main__':main()
