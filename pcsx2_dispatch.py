"""Isolated replay of the two virtual calls inside 1001.REL + 0x2be88."""
import hashlib,json,struct,subprocess,sys
from pathlib import Path
from collections import Counter
from unicorn import Uc,UC_ARCH_MIPS,UC_MODE_MIPS64,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.mips_const import UC_MIPS_REG_CP0_STATUS
from unicorn.mips_const import (UC_MIPS_REG_SP,UC_MIPS_REG_RA,UC_MIPS_REG_A0,
    UC_MIPS_REG_A1,UC_MIPS_REG_PC,UC_CPU_MIPS64_5KF)
from pcsx2_capture import PRIVATE,EE,word,match_boot,BOOT
from pcsx2_objects import pool_for
from pilot import boot

OFFSET=0x2be88
HASH='41b2bdc005ab19cf1cf48f11eeb7683425b1b3df97553584287c351d29131708'
OWNER=0x2100000
END=OWNER+0x1000
EMPTY=bytes.fromhex('0800e00300000000')
SOURCE=Path(__file__).resolve().parent


METHODS={
    2:(36,'80c9974c4ba535bdb25eebedb65fa2a5fb9420936e1a74aa441bdbd7fcc5aec9'),
    3:(40,'1ce938aa77c62609d4ffcc56ab00f3f594313cbca3d2fb97f9cd74c06599c295'),
    4:(28,'359b267e5df5f29093795c504051685cd63f78aff6cc3df7e493e68e08ac25f9'),
    5:(28,'f81bf81dc6f61c7533e381e0fbc2038791e5a58b42b725fa9a2db72904302ebd'),
    6:(8,'d35555c87985724a621bf7f65e8a906ca25f4b3b38ff733ce5296e4bfbc53045')
}

def classify(ram,targets):
    callbacks={}
    for pc in targets:
        if ram[pc:pc+8]==EMPTY:callbacks[pc]=1
        for method,(size,digest) in METHODS.items():
            if hashlib.sha256(ram[pc:pc+size]).hexdigest()==digest:callbacks[pc]=method
    return callbacks

def replay(ram,start,objects,permitted,callbacks):
    if hashlib.sha256(ram[start:start+112]).hexdigest()!=HASH:raise ValueError('wrong routine')
    vm=Uc(UC_ARCH_MIPS,UC_MODE_MIPS64)
    vm.ctl_set_cpu_model(UC_CPU_MIPS64_5KF)
    vm.reg_write(UC_MIPS_REG_CP0_STATUS,vm.reg_read(UC_MIPS_REG_CP0_STATUS)|(1<<29)|(1<<26))
    vm.mem_map(4096,EE-4096)
    vm.mem_write(4096,ram[4096:])
    vm.mem_map(OWNER,8192)
    vm.reg_write(UC_MIPS_REG_SP,OWNER+4096)
    vm.reg_write(UC_MIPS_REG_RA,END)
    initial=vm.context_save()
    inside={pc+i for pc,num in callbacks.items() for i in range(4,8 if num==1 else METHODS[num][0],4)}
    def writes(cpu,access,addr,size,value,_):
        if OWNER<=addr<OWNER+4096:return
        if not 4096<=addr<=EE-size or size not in (1,4):raise ValueError('unexpected store')
        if addr in inside or addr in permitted or start<=addr<start+112:raise ValueError('code store')
        case['writes'].append([addr,size,value&((1<<(8*size))-1)])
        case['restore'].append([addr,ram[addr:addr+size].hex()])
    vm.hook_add(UC_HOOK_MEM_WRITE,writes)
    def observe(cpu,pc,size,_):
        if start<=pc<start+112:return
        if pc in inside and pc not in permitted:return
        ret=cpu.reg_read(UC_MIPS_REG_RA)
        if pc not in permitted or ret-start not in (56,92):raise ValueError('unexpected target')
        slot=76 if ret-start==56 else 36
        case['trace'].append([slot,pc,cpu.reg_read(UC_MIPS_REG_A0)])
        if pc not in callbacks:
            case['stop']=1 if slot==76 else 2
            cpu.emu_stop()
    vm.hook_add(UC_HOOK_CODE,observe)
    def pairs():
        yield 0,0
        for i,obj in enumerate(objects):
            yield obj,0
            yield 0,obj
            yield obj,objects[(i+1)%len(objects)]
    for old,new in pairs():
        case=dict(old=old,next=new,trace=[],stop=0,writes=[],restore=[])
        vm.context_restore(initial)
        vm.mem_write(OWNER+4,struct.pack('<II',old,0))
        vm.reg_write(UC_MIPS_REG_A0,OWNER)
        vm.reg_write(UC_MIPS_REG_A1,new)
        vm.emu_start(start,END,count=64)
        if not case['stop'] and vm.reg_read(UC_MIPS_REG_PC)!=END:raise ValueError('incomplete dispatch')
        case['fields']=struct.unpack('<II',vm.mem_read(OWNER+4,8))
        for addr,hexdata in case['restore']:vm.mem_write(addr,bytes.fromhex(hexdata))
        yield case


def run(work):
    _,base,text=boot(work/'tlf'/BOOT)
    binary=PRIVATE/'dispatch.wasm'
    zig=work/'compiler/ziglang/zig.exe'
    obj=PRIVATE/'dispatch.o'
    subprocess.run([zig,'cc','-target','wasm32-freestanding','-O2','-c',
                    SOURCE/'block_dispatch.c','-o',obj],check=True)
    subprocess.run([zig,'wasm-ld','--no-entry','--allow-undefined',obj,'-o',binary],check=True)
    total=Counter()
    for path in sorted(PRIVATE.glob('*/ee.bin')):
        folder=path.parent
        report=json.loads((folder/'report.json').read_text())
        starts=[m['base'] for m in report['modules'] if m['module']=='1001.REL']
        if not starts:continue
        module,=starts
        data=path.read_bytes()
        if hashlib.sha256(data).hexdigest()!=folder.name:raise ValueError('snapshot digest')
        match_boot(data,base,text)
        pool,items=pool_for(data,report['modules'])
        targets={word(data,i['table']+off) for i in items for off in (0x4c,0x24)}
        callbacks=classify(data,targets)
        cases=list(replay(data,module+OFFSET,pool,targets,callbacks))
        dest=folder/'dispatch'
        dest.mkdir(exist_ok=True)
        (dest/'cases.json').write_text(json.dumps(cases))
        (dest/'callbacks.json').write_text(json.dumps(callbacks))
        subprocess.run(['node',SOURCE/'pcsx2_dispatch.js',folder,binary],check=True)
        stats=dict(cases=len(cases),returned=sum(not r['stop'] for r in cases),
                   stores=sum(len(r['writes']) for r in cases),
                   first_stop=sum(r['stop']==1 for r in cases),second_stop=sum(r['stop']==2 for r in cases),
                   calls=sum(len(r['trace']) for r in cases))
        total.update(stats)
        print(folder.name[:10],stats)
    if not total:raise ValueError('no 1001.REL samples')
    print('total',dict(total))

if __name__=='__main__':run(Path(sys.argv[1]))
