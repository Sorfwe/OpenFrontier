"""Execute relocated MIPS chains without call substitutions."""
from block_link import reachable,linked_source
from block_graph import resolve,LINK,digest,STRIDE,EXTENDED
from block_helpers import FILL_HASH
import block_seek as seek
import block_strings as strings
import block_cache as cache
import block_services as services
import block_close as close
import block_virtual as virtual
from wide_trace import ptr,FLOATS,MASK
from unicorn import *
from unicorn.mips_const import *
from pathlib import Path
from collections import Counter
import json,sys,struct,subprocess,csv,gc,re,math

BASE=0x6000000
END=BASE+8192*STRIDE


def exceptional_division(num,den,signed):
    # PCSX2 2.8.2 R5900OpcodeImpl.cpp, DIV and DIVU. Return LO, HI.
    num&=MASK
    den&=MASK
    if den==0:
        return (1 if signed and num>>31 else -1,num if num<1<<31 else num-(1<<32))
    if signed and num==1<<31 and den==MASK:return -(1<<31),0
    return None


def sound_fixture(seed,owner):
    # A real list terminator, matching / foreign owners, loop & mask flags,
    # valid and stale handles. These are initial words, never call results.
    slot=seed%64
    handle=0x10000+slot
    node=0x1f91f90+slot*204
    asset=0x2c00000
    return {0x1e3ffe8:0 if seed%8==0 else node,node+0x74:0,
            node+0x88:owner if seed%8!=1 else owner+16,
            node+0x40:asset,node+0x44:1,asset+0xf0+0x40:int(seed%8!=2),
            node+0x8c:int(seed%8!=3),node+4:handle if seed%8!=4 else 0}


def fixture_plan(root,nodes,graph):
    plan=[]
    dependencies=reachable(graph,[root])
    if ('BIN/1001.REL',0x59100) in dependencies or ('BIN/1001.REL',0x58f60) in dependencies:
        plan.append(('table',))
    if ('BIN/1001.REL',0xecb38) in dependencies:
        plan.append(('lookup',))
    if ('SCUS_975.58',0x1df2c30) in dependencies:
        code=re.sub(r'(?m)^\s*upper\d+ = [^;]+;','',nodes[root][2])
        match=re.search(r'local0 = read32\(a(?: \+ (\d+)u)?\);\s+a = read32\(local0(?: \+ (\d+)u)?\);\s+value = invoke',code)
        if match:
            plan.append(('handle',int(match[1] or 0),int(match[2] or 0)))
    return plan


def fixture(plan,seed,owner):
    words={}
    for item in plan:
        if item[0]=='table':
            words[0x1d0000+5004+11264]=seed%4
        if item[0]=='lookup':
            table=ptr(((0x1c0000-31656)>>2)+seed*37)+30656
            words.update({table:0x2300000,table+8:2,table+12:int(seed%7!=0),
                          table+16:1,table+20:1+seed%5,table+24:0,
                          0x2300000:owner,0x2300004:ptr(seed+33)})
        if item[0]=='handle':
            outer=ptr(((owner+item[1])>>2)+seed*37)
            slot=seed%128
            handle=0x10000+slot
            words[outer+item[2]]=handle
            words[0x1f91f90+slot*204+4]=handle if seed%2 else 0
    return words


def trial_word(mode,seed,index,default):
    # Generate bounded counts, flags, short linked lists and aligned pointers.
    # A mode is fixed for both independent sets, never selected per input.
    variant=abs(mode)//32
    family=variant//4096
    variant%=4096
    bit=abs(mode)%32
    mixed=((index*2654435761)^(variant*2246822519))&MASK
    mixed=(mixed^(mixed>>16))*0x7feb352d&MASK
    mixed^=mixed>>15
    if (mixed&31)>=bit:return default
    if family==1:
        return 0x1400000+8*((seed+index)%16)
    if family==2:
        return (0,1,seed%8,seed%64)[(seed+(mixed>>5))%4]
    if family==3:
        return (0,default,default,1)[(seed+(mixed>>5))%4]
    if family==4:
        return (0x3f800000,0x40000000,0,0xbf800000)[(seed+(mixed>>5))%4]
    value=(0,1,seed%4,seed%16,seed&1,0x3f800000,0x0000ffff,1<<(seed%8))
    return value[(mixed>>8)%len(value)]


def field_word(mode,seed,delta,address,width,default):
    """Keep the same field layout across changing synthetic base pointers."""
    variant=(mode>>8)&4095
    mix=((delta&65535)*2654435761+variant*2246822519)&MASK
    mix^=mix>>16
    mix=(mix*0x7feb352d)&MASK
    mix^=mix>>15
    kind=(mode>>5)&7
    if width<4:
        value=(seed+(mix>>8))%8
        number=(0,1,value&1,value,1<<value,0xff,seed%64,seed%4)[(kind+(mix>>5))&7]
        return number<<(8*(address&3))&MASK
    if (mix&31)>=(mode&31):return default
    return (0,1,seed%5,0x3f800000,seed&1,default&~63,
            (seed%7)*4,default if seed&1 else 0)[(kind+(mix>>5))&7]


def argument_profile(mode,seed,args):
    mask=mode&255
    family=mode>>8&7
    for j in range(8):
        if mask&(1<<j):
            args[j]=(seed%5,seed&1,seed%33,0,1,args[j]&~63,
                     args[j] if seed%2 else 0,args[0])[family]


def prepare(root,nodes,graph,*,unit=None,mode=0,seeds=None,snapshot=None,objects=None):
    if snapshot is not None and (mode or len(snapshot)!=0x2000000):
        raise ValueError('expected 32 MiB without fixture modes')
    vm=Uc(UC_ARCH_MIPS,UC_MODE_MIPS64)
    vm.ctl_set_cpu_model(UC_CPU_MIPS64_5KF)
    vm.reg_write(UC_MIPS_REG_CP0_STATUS,vm.reg_read(UC_MIPS_REG_CP0_STATUS)|(1<<29)|(1<<26))
    vm.mem_map(4096,0x4000000-4096,UC_PROT_READ|UC_PROT_WRITE)
    vm.mem_map(BASE,END-BASE+4096,UC_PROT_READ|UC_PROT_EXEC)
    calls={}
    accesses={}
    likely={}
    copies={}
    packed={}
    vectors={}
    accumulates={}
    second_products={}
    divisions={}
    unaligned_words=set()
    spill_vectors={}
    square_roots={}
    starts={}
    sizes={}
    switches={}
    optional={}
    scheduler_sites={}
    indirect={}
    cache_pc=None
    table_words={}
    methods={}
    used=reachable(graph,[root])
    live_targets={graph[k][j] for k in used for j in graph[k] if (k,j) in virtual.SITES}
    if live_targets and snapshot is not None and not virtual.observed(snapshot):
        raise ValueError('unrecognized virtual table')
    def addr(k):
        if k in live_targets:return virtual.BASE+k[1]
        if k in (('SCUS_975.58',seek.BACKEND),('SCUS_975.58',seek.READ_BACKEND),('SCUS_975.58',close.BACKEND)):return k[1]
        pc=BASE+nodes[k][0]*STRIDE
        if pc>=END:raise ValueError("arena size")
        return pc
    for k in used:
        idx,body,_,skip=nodes[k]
        pc=addr(k)
        from block_optional import callback
        arg=callback(body)
        if arg:optional[pc]=UC_MIPS_REG_0+arg
        for i,(pos,entries) in getattr(skip,'tables',{}).items():
            reg=UC_MIPS_REG_0+(struct.unpack_from('<I',body,i*4)[0]>>21&31)
            origin=k[1]
            if snapshot is not None:
                # Relocated table addresses and code use the same module base.
                if not hasattr(skip,'module_base'):raise ValueError('requires live table relocation')
                origin=k[1]+skip.module_base
            switches[pc+i*4]=(reg,{v:pc+v-origin for v in entries})
            for j,v in enumerate(entries):
                if table_words.setdefault(pos+4*j,v)!=v:raise ValueError('overlapping tables')
        starts[pc]=k
        sizes[pc]=len(body)
        code=bytearray(body)
        helper=digest(body)
        if helper==cache.STUB:
            if snapshot is not None and not cache.checked(snapshot):raise ValueError('unknown cache handler')
            replay=cache.Replay(cache.kernel())
            cache_pc=pc+4
            struct.pack_into('<I',code,4,0)
        if isinstance(k,tuple) and k[0]=='SCUS_975.58' and k[1] in services.SPECS:
            if snapshot is not None and not services.valid(snapshot):raise ValueError('unknown kernel')
            if not scheduler_sites:scheduler=services.Scheduler()
            scheduler_sites[pc+4]=k[1]
            struct.pack_into('<I',code,4,0)
        if pc in (seek.BACKEND,seek.READ_BACKEND,close.BACKEND):
            vm.mem_protect(pc&~4095,8192,UC_PROT_READ|UC_PROT_EXEC)
        if k in live_targets:
            vm.mem_protect(pc&~4095,4096,UC_PROT_READ|UC_PROT_EXEC)
            methods.update({p:pc for p in range(pc,pc+len(body),4)})
        if digest(body)==FILL_HASH:
            # 5Kf lacks R5900 packed halfword broadcast and 128-bit stores.
            for index in (11,14,15,19):
                packed[pc+index*4]=index
                struct.pack_into('<I',code,index*4,0)
            accesses[pc+29*4]=(UC_MIPS_REG_A3,0,8,True)
        for i,t in graph[k].items():
            if (k,i) in virtual.SITES:
                indirect[pc+4*i]=(UC_MIPS_REG_0+virtual.SITES[k,i][0],addr(t))
            elif k==('SCUS_975.58',close.WRAPPER) and i==close.SITE:
                if snapshot is not None and not close.observed(snapshot):raise ValueError('unknown close backend')
                indirect[pc+4*i]=(UC_MIPS_REG_V0,close.BACKEND)
            elif k not in (('SCUS_975.58',seek.WRAPPER),('SCUS_975.58',seek.READ_WRAPPER)):
                struct.pack_into('<I',code,4*i,0x0c000000|(addr(t)//4))
            calls[pc+4*i]=(addr(t),idx*(STRIDE//4)+i)
        for i,(word,) in enumerate(struct.iter_unpack('<I',body)):
            op=word>>26
            if EXTENDED and word&0xfc00ffff in (26,27):
                divisions[pc+4*i]=(UC_MIPS_REG_0+(word>>21&31),UC_MIPS_REG_0+(word>>16&31),word&63==26)
            if EXTENDED and op in (34,46):
                at=pc+4*i
                unaligned_words.add(at)
                accesses[at]=(UC_MIPS_REG_0+(word>>21&31),((word&65535)^32768)-32768-(3 if op==34 else 0),4,op==46)
            if EXTENDED and word&0xfc0007ff in (0x70000018,0x70000019):
                second_products[pc+4*i]=word
                struct.pack_into('<I',code,4*i,0)
            if EXTENDED and word&0xfc0007ff in (0x70000000,0x70000001):
                accumulates[pc+4*i]=word
                struct.pack_into('<I',code,4*i,0)
            if ((helper in strings.HELPERS or helper==strings.COMPARE) and op in (28,30,31)) or (EXTENDED and helper!=FILL_HASH and
                    ((op in (30,31) and i not in skip) or
                     (op==28 and word&2047 in (0x4a9,0x389,0x3a9,0x4e9,0x489,0x4c9,0x248,0x48)))):
                vectors[pc+4*i]=word
                struct.pack_into('<I',code,4*i,0)
            if op in (30,31) and i in skip:
                spill_vectors[pc+4*i]=word
                # Only the low 64 bits of a preserved GPR are modelled by 5Kf.
                struct.pack_into('<I',code,i*4,((55 if op==30 else 63)<<26)|(word&0x3ffffff))
            if op in (55,63) and i not in skip and digest(body)!=FILL_HASH:
                accesses[pc+4*i]=(UC_MIPS_REG_0+(word>>21&31),((word&65535)^32768)-32768,8,op==63)
            widths={32:1,33:2,35:4,36:1,37:2,39:4,40:1,41:2,43:4,49:4,57:4}
            if op==17 and (word>>21)&31==8 and (word>>16)&2:
                likely[pc+4*i+4]=(17,0,(word>>16)&1)
            if op in (20,21,22,23) or op==1 and (word>>16&31) in (2,3):
                likely[pc+4*i+4]=(op,(word>>21)&31,(word>>16)&31)
            if op in (26,45):
                at=pc+4*i
                accesses[at]=(UC_MIPS_REG_0+(word>>21&31),((word&65535)^32768)-32768-(7 if op==26 else 0),8,op==45)
            if op in widths:
                accesses[pc+4*i]=(UC_MIPS_REG_0+(word>>21&31),((word&65535)^32768)-32768,widths[op],op in (40,41,43,57))
            if word&0xffe0f83f==0x46000004:
                square_roots[pc+i*4]=(UC_MIPS_REG_F0+(word>>16&31),UC_MIPS_REG_F0+(word>>6&31))
                struct.pack_into('<I',code,4*i,0)
            if word&0xfc0007ff in (0x18,0x19) and word>>11&31:
                copies[pc+4*i]=UC_MIPS_REG_0+((word>>11)&31)
                struct.pack_into('<I',code,4*i,word&~(31<<11))
        vm.mem_write(pc,bytes(code))
    vm.reg_write(UC_MIPS_REG_RA,END)
    vm.reg_write(UC_MIPS_REG_SP,0x3f08000)
    state=vm.context_save()
    def preload(a,n):
        if snapshot is None:return
        if 0x3ef0000<=a and a+n<=0x3f10000:
            if not all(i in ram for i in range(a,a+n)):raise ValueError('uninitialized scratch')
            return
        if not 4096<=a<=len(snapshot)-n:raise ValueError('outside capture')
        for off in range(a&~3,a+n,4):
            if off in initial:continue
            initial[off]=int.from_bytes(snapshot[off:off+4],'little')
            for i in range(off,off+4):ram.setdefault(i,snapshot[i])
    def execute(cpu,pc,size,_):
        # Memory instrumentation in Unicorn can re-enter a branch target
        # after a memory operation in a delay slot. Sample at instruction
        # boundaries and read actual completed stores from guest RAM.
        nonlocal store,product,fix_div,jump
        if jump and pc!=jump[0]+4:
            _,destination,reg,v=jump
            if pc!=destination:raise ValueError('jump destination')
            cpu.reg_write(reg,v)
            jump=None
        if pc in switches:
            reg,targets=switches[pc]
            v=cpu.reg_read(reg)
            if v not in targets:raise ValueError('unexpected table target')
            jump=(pc,targets[v],reg,v)
            cpu.reg_write(reg,targets[v])
        if fix_div is not None:
            cpu.reg_write(UC_MIPS_REG_LO,fix_div[0])
            cpu.reg_write(UC_MIPS_REG_HI,fix_div[1])
            fix_div=None
        if pc in divisions:
            num,den,signed=divisions[pc]
            fix_div=exceptional_division(cpu.reg_read(num),cpu.reg_read(den),signed)
        if product is not None:
            cpu.reg_write(product,cpu.reg_read(UC_MIPS_REG_LO))
            product=None
        if store is not None:
            a,n=store
            v=int.from_bytes(cpu.mem_read(a,n),'little')
            for part in range(0,n,4):
                events.extend((2,min(n,4),a+part,(v>>(part*8))&MASK))
            for b in range(n):ram[a+b]=v>>(8*b)&255
            store=None
        base=methods.get(pc,pc&~(STRIDE-1))
        if seek.BACKEND<=pc<seek.BACKEND+280:base=seek.BACKEND
        if seek.READ_BACKEND<=pc<seek.READ_BACKEND+468:base=seek.READ_BACKEND
        if close.BACKEND<=pc<close.BACKEND+28:base=close.BACKEND
        if pc-base>=sizes.get(base,0):raise ValueError('unexpected PC')
        if pc in packed:
            which=packed[pc]
            if which==11:
                pair=cpu.reg_read(UC_MIPS_REG_0+8)&65535
                cpu.reg_write(UC_MIPS_REG_V1,pair*0x0001000100010001)
            elif which==14:
                cpu.reg_write(UC_MIPS_REG_0+8,cpu.reg_read(UC_MIPS_REG_V1))
            else:
                dest=cpu.reg_read(UC_MIPS_REG_A3)
                if dest%16 or not 4096<=dest<=0x4000000-16:raise ValueError('packed address')
                quad=cpu.reg_read(UC_MIPS_REG_0+8).to_bytes(8,'little')*2
                cpu.mem_write(dest,quad)
                for i,v in enumerate(quad):ram[dest+i]=v
                for i in range(0,16,4):events.extend((2,4,dest+i,int.from_bytes(quad[i:i+4],'little')))

        if pc in indirect and cpu.reg_read(indirect[pc][0])!=indirect[pc][1]:
            raise ValueError('unknown indirect target')
        if pc in scheduler_sites:
            service=scheduler_sites[pc]
            if cpu.reg_read(UC_MIPS_REG_V1)!=services.SPECS[service][0]:raise ValueError('unknown service')
            def load(address):
                preload(address,4)
                if not all(address+i in ram for i in range(4)):raise ValueError('missing scheduler state')
                return sum(ram[address+i]<<(8*i) for i in range(4))
            actions,reg_values=scheduler.run(service,cpu.reg_read(UC_MIPS_REG_A0),load)
            for tag,address,v in actions:
                events.extend((tag,4,address,v))
                if tag==2:
                    for i in range(4):ram[address+i]=(v>>(8*i))&255
            for reg,v in reg_values.items():cpu.reg_write(UC_MIPS_REG_0+reg,v)
        if pc==cache_pc:
            if cpu.reg_read(UC_MIPS_REG_V1)!=100:raise ValueError('unexpected syscall')
            ops,regs=replay.run(cpu.reg_read(UC_MIPS_REG_A0))
            events.extend(ops)
            cpu.reg_write(UC_MIPS_REG_V1,400)
            for reg,value in regs.items():cpu.reg_write(UC_MIPS_REG_0+reg,value)
        if pc in optional and cpu.reg_read(optional[pc]):raise ValueError('non-null callback')
        if pc in starts and (pc!=addr(root) or cpu.reg_read(UC_MIPS_REG_RA)!=END):
            site=cpu.reg_read(UC_MIPS_REG_RA)-8
            if site not in calls or calls[site][0]!=pc:raise ValueError('wrong destination')
            events.extend((3,calls[site][1]))
        if pc in likely:
            op,rs,rt=likely[pc]
            x=cpu.reg_read(UC_MIPS_REG_0+rs)
            y=cpu.reg_read(UC_MIPS_REG_0+rt)
            signed=x if x<1<<63 else x-(1<<64)
            if not {17:(cpu.reg_read(UC_MIPS_REG_FCSR)>>23)&1==rt,20:x==y,21:x!=y,22:signed<=0,23:signed>0,1:(signed<0 if rt==2 else signed>=0)}[op]:return
        if pc in spill_vectors:
            instr=spill_vectors[pc]
            reg=(instr>>16)&31
            loc=cpu.reg_read(UC_MIPS_REG_SP)+((instr&65535)^32768)-32768
            if instr>>26==31:quad_stack[loc]=upper.get(reg,0)
            elif loc in quad_stack:upper[reg]=quad_stack[loc]
            else:raise ValueError('missing vector spill')
        if pc in second_products:
            instr=second_products[pc]
            s,t,d=[(instr>>i)&31 for i in (21,16,11)]
            low=(cpu.reg_read(UC_MIPS_REG_0+s)*cpu.reg_read(UC_MIPS_REG_0+t))&MASK
            if d:cpu.reg_write(UC_MIPS_REG_0+d,low if low<1<<31 else low-(1<<32))
        if pc in accumulates:
            instr=accumulates[pc]
            s,t,d=[(instr>>i)&31 for i in (21,16,11)]
            low=(cpu.reg_read(UC_MIPS_REG_LO)+cpu.reg_read(UC_MIPS_REG_0+s)*cpu.reg_read(UC_MIPS_REG_0+t))&MASK
            low=low if low<1<<31 else low-(1<<32)
            cpu.reg_write(UC_MIPS_REG_LO,low)
            if d:cpu.reg_write(UC_MIPS_REG_0+d,low)
        if pc in vectors:
            instr=vectors[pc]
            op=instr>>26
            s,t,d=[(instr>>i)&31 for i in (21,16,11)]
            def quad(reg):
                return cpu.reg_read(UC_MIPS_REG_0+reg)|(upper.get(reg,0)<<64)
            def put(reg,v):
                if not reg:raise ValueError('zero packed destination')
                cpu.reg_write(UC_MIPS_REG_0+reg,v&0xffffffffffffffff)
                upper[reg]=v>>64
            if op==28:
                put(d,strings.operate(instr&2047,quad(s),quad(t)))
            else:
                a=(quad(s)+((instr&65535)^32768)-32768)&MASK
                if a%16 or not 4096<=a<=0x4000000-16:raise ValueError('quad alignment')
                if op==30:
                    preload(a,16)
                    if mode:
                        for off in range(a,a+16,4):initial.setdefault(off,ptr((off>>2)+seed*37))
                    v=int.from_bytes(bytes(ram.get(a+i,ptr(((a+i)>>2)+seed*37)>>(8*(i&3))&255) for i in range(16)),'little')
                    put(t,v)
                else:
                    v=quad(t)
                    for i in range(16):ram[a+i]=v>>(8*i)&255
                for i in range(0,16,4):events.extend((op-29,4,a+i,(v>>(8*i))&MASK))
        if pc in copies:product=copies[pc]
        if pc in square_roots:
            src,dest=square_roots[pc]
            magnitude=cpu.reg_read(src)&0x7fffffff
            if magnitude>=0x7f800000:raise ValueError('nonfinite square root')
            x=struct.unpack('<f',struct.pack('<I',magnitude))[0] if magnitude>=0x800000 else 0.
            cpu.reg_write(dest,struct.unpack('<I',struct.pack('<f',math.sqrt(x)))[0])
        if pc in accesses:
            reg,delta,n,write=accesses[pc]
            a=(cpu.reg_read(reg)+delta)&MASK
            if not 4096<=a<=0x4000000-n or (n!=8 and a%n and pc not in unaligned_words):raise ValueError('invalid address')
            if write:
                store=(a,n)
            else:
                preload(a,n)
                if mode:
                    for offset in range(a&~3,a+n,4):
                        if offset in initial:continue
                        default=ptr((offset>>2)+seed*37)
                        if mode>=0x200000:
                            v=field_word(mode,seed,delta+offset-(a&~3),a,n,default)
                        else:v=trial_word(mode,seed,offset>>2,default)
                        # A second load can have a different width or base. Preserve
                        # even the default word from the first read for both runners.
                        initial[offset]=v
                        if v!=default:
                            for b in range(4):ram.setdefault(offset+b,(v>>(8*b))&255)
                value=bytes(ram.get(a+b,ptr(((a+b)>>2)+seed*37)>>(8*((a+b)&3))&255) for b in range(n))
                cpu.mem_write(a,value)
                for part in range(0,n,4):
                    events.extend((1,min(n,4),a+part,int.from_bytes(value[part:part+4],'little')))
    vm.hook_add(UC_HOOK_CODE,execute)

    plan=fixture_plan(root,nodes,graph)
    cases=[]
    profile=mode
    for seed in (seeds if seeds is not None else (*range(128),*range(811,939))):
        jump=None
        mode=profile[seed//8%2] if isinstance(profile,list) else profile
        registers=mode if 0x100000<=mode<0x200000 else 0
        if registers:mode=0
        elif mode>=0x40000000:
            registers=(mode>>16)&2047
            mode=0x200000+(mode&65535)
        fix_div=None
        product=None
        vm.context_restore(state)
        store=None
        events=[]
        ram={}
        upper={}
        quad_stack={}
        args=[ptr(seed*11+j*103) for j in range(8)]
        if objects:
            args[0]=objects[seed%len(objects)]
            args[1]=objects[(seed+7)%len(objects)]
        if 0<mode<0x100000:
            args=[trial_word(mode,seed,j+100,x) for j,x in enumerate(args)]
        if registers:argument_profile(registers,seed,args)
        if unit in ('2189','2595','4948','3013','2217','2218','2223'):
            args[2]=seed%(9 if unit=='2189' else 97)
            if unit in ('2189','4948'):
                args[0]&=~15
                args[1]&=~63
        initial=sound_fixture(seed,args[0]) if unit=='2873' else fixture(plan,seed,args[0])
        if mode//131072==1:
            for slot in range(0,128,8):
                initial[0x1f91f90+slot*204+4]=0x1400000+slot if seed%2 else 0
        if snapshot is not None:
            initial={}
            if unit=='2227':
                args[:3]=[0,seed%128,seed%4]
            elif unit in close.UNITS:args[0]=seed%18+int(unit!='2229')
        elif unit in close.UNITS:close.fixture(unit,seed,args,initial)
        elif unit=='4111':
            initial[args[1]+64]=0x2200000
            initial[args[1]+68]=seed%8
            initial[0x2200004]=0x2300000
        elif unit=='2227':initial=seek.fixture(seed,args)
        elif unit=='2358':
            # A small record index and a 2-byte record, not a pointer argument.
            args[0]=seed%64
            table=0x1400000+(seed%16)*0x4000
            record=table+11758+2*args[0]
            initial[0x180000-20904]=table
            initial[record&~3]=(seed%3)<<(8*((record+1)&3))
        elif unit=='3276':
            # Explicit owner chain, busy flag and game-state mask.
            player=0x1200000+4096*(seed%64)
            initial.update({args[0]+4:0x1100000,0x1100014:player,
                            player+964:(seed%3==0)<<16,0x180000-20904:0x1600000,
                            0x1600000+1180:(seed%3==1)<<16})
        elif unit in ('2878','2879'):
            # Four 48-byte entries, an enable flag and two optional fields.
            # Disjoint from the generated owner range [0x1000000,0x2000000).
            initial.update({args[0]+52:0x2200000,args[0]+56:int(seed%7!=0),
                            args[0]+64:seed%5,args[0]+68:seed,
                            args[0]+116:seed+1,args[0]+120:seed+2})
            if seed&1:args[3]=MASK
            if seed&2:args[4]=MASK
        elif unit=='4959':
            # Exercise status both ways at zero speed and above the cutoff.
            initial.update({args[0]+12:0x2300000,0x2300004:0x3f800000 if seed%3==0 else 0,
                            0x2300010:seed&1})
        elif unit=='3823':
            # Distances below, equal to and above the radius, plus a set flag.
            origin=0x200000-9372
            x=struct.unpack('<I',struct.pack('<f',float(seed%5)))[0]
            initial.update({args[0]+36:int(seed%7==0),args[0]+4:0x1100000,
                            0x1100014:0x1200000,args[0]+16:0x1300000,
                            0x1300014:0x40000000,origin:0,origin+8:0,
                            0x1200030:x,0x1200038:0})
        elif unit=='4745':
            # Four two-bit fields. The high pair controls the valid index range.
            initial.update({args[0]+84:0x1100000,0x1100018:seed%4,
                            0x1a0000-25128:0x1200000,0x1200000+1184:(seed*37)&255})
        elif unit=='2617':
            def follow(address):return ptr((address>>2)+seed*37)
            obj=follow(follow(follow(args[0]+4)+20)+956)
            initial[obj+68]=(seed%5)<<8
        if snapshot is None:
            if (virtual.MODULE,virtual.FIND) in used:virtual.fixture(seed,args,initial)
            if (virtual.MODULE,virtual.CHANGE) in used:virtual.transition(seed,args,initial)
            if scheduler_sites:services.fixture(unit,seed,args,initial)
            for address,v in table_words.items():
                if initial.setdefault(address,v)!=v:raise ValueError('fixture overlaps table')
        for a,v in initial.items():
            for i in range(4):ram[a+i]=(v>>(8*i))&255
        fp=[FLOATS[(seed+j)%8] for j in range(4)]
        for j,x in enumerate(args):vm.reg_write(UC_MIPS_REG_A0+j,x if x<2**31 else x-2**32)
        for j,x in enumerate(fp):vm.reg_write(UC_MIPS_REG_F12+j,struct.unpack('<I',struct.pack('<f',x))[0])
        vm.emu_start(addr(root),END,count=4096)
        if product is not None:vm.reg_write(product,vm.reg_read(UC_MIPS_REG_LO))
        if vm.reg_read(UC_MIPS_REG_PC)!=END or vm.reg_read(UC_MIPS_REG_SP)!=0x3f08000:
            raise ValueError('return')
        if store is not None:
            a,n=store
            events.extend((2,n,a,int.from_bytes(vm.mem_read(a,n),'little')))
        events.extend((4,vm.reg_read(UC_MIPS_REG_V0)&MASK,vm.reg_read(UC_MIPS_REG_F0)&MASK))
        cases.append((args+fp,events,initial) if initial else (args+fp,events))
    return cases,sorted(v[1] for v in calls.values()),len(copies)


def run(path):
    bundle=resolve(path)
    if linked_source(bundle)!=(LINK/'linked.c').read_text():raise ValueError('stale build')
    roots,nodes,graph,_,_,closed=bundle
    failures={}
    modes=json.loads((LINK/'modes.json').read_text()) if (LINK/'modes.json').exists() else {}
    with (LINK/'original.jsonl').open('w') as out:
        for pos,k in enumerate(sorted(roots.keys()&closed)):
            if pos%8==0:gc.collect()
            idx=roots[k]['id']
            try:
                cases,sites,mult=prepare(k,nodes,graph,unit=idx,mode=modes.get(idx,0))
                out.write(json.dumps([idx,cases,sites,mult],separators=(',',':'))+'\n')
            except (ValueError,UcError) as e:failures[idx]=str(e)
    print(Counter(failures.values()),flush=True)
    (LINK/'failures.json').write_text(json.dumps(failures,indent=2))
    subprocess.run(['node','block_verify.js',str(LINK)],check=True)
    from block_proof import commit
    commit(LINK)


if __name__=='__main__':run(Path(sys.argv[1]))
