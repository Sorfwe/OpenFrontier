"""Recover C expressions, local variables, conditionals and calls for short EE functions."""
import csv, struct, re, sys, subprocess
from collections import Counter
from pathlib import Path
from functools import lru_cache
from wide import WIDE, h, digest

HEADER = """typedef unsigned int Word;
typedef signed int Int;
typedef union {float f; Word w;} Bits;
static inline float asFloat(Word w) { return (Bits){.w=w}.f; }
static inline Word bits(float f) { return (Bits){.f=f}.w; }
__attribute__((import_module("env"))) extern Word read8(Word),read16(Word),read32(Word);
__attribute__((import_module("env"))) extern void write8(Word,Word),write16(Word,Word),write32(Word,Word);
__attribute__((import_module("env"))) extern Word invoke(Word,Word,Word,Word,Word,Word,Word,Word,Word);
__attribute__((import_module("env"))) extern Word floatResult(void);
__attribute__((import_module("env"))) extern void result(Word,Word);
"""

def inputs(root):
    _,base,text=h.boot(root/h.TARGET)
    @lru_cache(6)
    def module(src):
        return (root/src).read_bytes()
    for idx,row in enumerate(csv.DictReader(open(WIDE/'pool.csv')),1):
        a=int(row['address'])
        src=row['source']
        n=int(row['size'])
        body=text[a-base:a-base+n] if src==h.TARGET else module(src)[a:a+n]
        if digest(body)!=row['sha256']: raise ValueError('disc mismatch')
        yield idx,row,body

V=['0','tmp','value','second','a','b','c','d','arg4','arg5','arg6','arg7',
   't0','t1','t2','t3']+['local'+str(i) for i in range(8)]+['t4','t5','k0','k1','gp','frame','saved','link']
F=['fp'+str(i) for i in range(32)]
F[0]='answer'
F[12:16]=['x','y','z','w']

def pair_end(words,i,targets):
    """Recognize two halves with at most one independent instruction between."""
    w=words[i]
    op=w>>26
    rs,rt=w>>21&31,w>>16&31
    right,gap={34:(38,3),42:(46,3),26:(27,7),44:(45,7)}[op]
    def matches(j):
        return (j<len(words) and j not in targets and words[j]>>26==right
                and words[j]&0x3ffffff==(w&0x3ffffff)-gap)
    if matches(i+1):return i+1
    if i+1 in targets or not matches(i+2):return None
    mid=words[i+1]
    m=mid>>26
    if op in (44,42) and m in (3,4,5,6,7) and 31 not in (rs,rt):return i+2
    if m in (9,12,13,14,15):dest=mid>>16&31
    elif m==0 and mid&63 in (0,2,33,35,36,37,38,45):dest=mid>>11&31
    else:return None
    if dest in (rs,rt):return None
    if op in (26,34) and rt in (mid>>21&31,mid>>16&31):return None
    return i+2


def recover(idx,body,addr,*,ee_product=False,allow_loops=False,extended=False,tables=None):
    ops=h.decode(body,addr)
    words=struct.unpack('<%dI'%len(ops),body)
    lines=[]
    targets=set()
    back=set()
    skip=set()
    slots={}
    saves=set()
    if extended:
        for w in words:
            if w>>26==55 and w>>21&31==29:saves.add((w>>16&31,w&65535))
    calls={}
    for i,o in enumerate(ops):
        if o.isBranch():
            j=(o.getBranchVramGeneric()-addr)//4
            if not 0<=j<len(ops)-1 or j==i+1: raise ValueError('branch boundary')
            if j<=i:
                if not allow_loops:raise ValueError('loop')
                back.add(j)
            targets.add(j)
    if tables:
        from block_switch import FrameSlots
        skip=FrameSlots(skip,tables)
        targets.update((v-addr)//4 for pos,entries in tables.values() for v in entries)
    pairs=set()
    def emit(s):
        lines.append('    '+s)
    guarded=None
    if extended and len(body) in (144,356):
        from block_optional import callback
        guarded=callback(body)
        if guarded:emit(f'if ({V[guarded]}) __builtin_trap();')
    def full(reg):
        return f'(((unsigned long long)upper{reg}<<32)|{V[reg]})' if reg else '0ULL'
    def expr(i):
        word=words[i]
        op=ops[i].getOpcodeName()
        rs,rt,rd,sh=[(word>>k)&31 for k in (21,16,11,6)]
        u=word&65535
        imm=u if u<32768 else u-65536
        a,b,c=V[rs],V[rt],V[rd]
        f,g,k=F[rd],F[rt],F[sh]
        def assign(name,val):
            if name=='0':raise ValueError('discard')
            if name!=val: emit(f'{name} = {val};')
            if extended and name in V[1:] and op not in ('ld','lq','ldl','por'):
                emit(f'upper{V.index(name)} = '+('0;' if op=='lwu' else f'(Word)((Int){name} >> 31);'))
        def put64(reg,expression):
            if not reg:raise ValueError('discard')
            emit(f'{{ unsigned long long both = {expression};')
            emit(f'{V[reg]}=(Word)both; upper{reg}=(Word)(both>>32); }}')
        def offset():
            if not imm:return a
            return f'{a} {"+" if imm>0 else "-"} {abs(imm)}u'
        if i in pairs or op=='nop':return
        if guarded and op=='jalr':
            emit('__builtin_trap();')
            return
        if extended and op in ('daddu','dsubu','and','or','xor','nor'):
            sign={'daddu':'+','dsubu':'-','and':'&','or':'|','xor':'^','nor':'|'}[op]
            put64(rd,('~' if op=='nor' else '')+f'({full(rs)} {sign} {full(rt)})')
            return
        if extended and op in ('daddiu','ori','andi','xori'):
            sign={'daddiu':'+','ori':'|','andi':'&','xori':'^'}[op]
            put64(rt,f'{full(rs)} {sign} ({imm if op=="daddiu" else u})')
            return
        if extended and op in ('slti','sltiu','slt','sltu'):
            cast='(unsigned long long)' if op.endswith('u') else '(long long)'
            right=str(imm) if 'i' in op else full(rt)
            assign(b if 'i' in op else c,f'{cast}{full(rs)} < {cast}({right})')
            return
        if extended and op in ('pcpyld','pcpyud','psubb','psubw','pand','pnor','pxor'):
            if not rd:raise ValueError('packed destination')
            emit(f'{{ unsigned long long leftLo={full(rs)}, rightLo={full(rt)};')
            emit(f'unsigned long long leftHi=r->wide[{rs}], rightHi=r->wide[{rt}];')
            if op=='pcpyld':lo,hi='rightLo','leftLo'
            elif op=='pcpyud':lo,hi='leftHi','rightHi'
            elif op=='pxor':lo,hi='leftLo^rightLo','leftHi^rightHi'
            elif op in ('pand','pnor'):
                def combine(x,y):return f'{x}&{y}' if op=='pand' else f'~({x}|{y})'
                lo,hi=combine('leftLo','rightLo'),combine('leftHi','rightHi')
            else:
                bits=8 if op=='psubb' else 32
                mask=(1<<bits)-1
                emit('unsigned long long lowBits=0, highBits=0;')
                emit(f'for(Word shift=0;shift<64;shift+={bits}) {{')
                for part,field in [('Lo','lowBits'),('Hi','highBits')]:
                    emit(f'{field} |= (((left{part}>>shift)-(right{part}>>shift)) & {mask}ULL)<<shift;')
                emit('}')
                lo,hi='lowBits','highBits'
            put64(rd,lo)
            emit(f'r->wide[{rd}]={hi}; }}')
            return
        if extended and op in ('lwl','swl'):
            if (i+1 in targets or i+1>=len(ops) or not rt or (rs==rt and op=='lwl')
                    or (i and (ops[i-1].isBranch() or ops[i-1].isFunctionCall() or ops[i-1].isJrRa()))
                    or pair_end(words,i,targets) is None):
                raise ValueError('unaligned word pair')
            pairs.add(pair_end(words,i,targets))
            imm-=3
            if op=='lwl':assign(b,f'read32({offset()})')
            else:emit(f'write32({offset()}, {b});')
            return
        if extended and op in ('mult1','multu1') and rd:
            assign(c,f'{a} * {b}')
            return
        if extended and op in ('mult','multu'):
            typ='(long long)(Int)' if op=='mult' else '(unsigned long long)'
            emit(f'{{ unsigned long long product64={typ}{a} * {typ}{b};')
            emit('quotient=(Word)product64; remainderWord=(Word)(product64>>32); }')
            if rd:assign(c,'quotient')
            return
        if extended and op=='mtlo':
            emit(f'quotient = {a};')
            return
        if extended and op in ('madd','maddu'):
            prefix=[]
            for prior in reversed(ops[:i]):
                if prior.isFunctionCall() or prior.getOpcodeName() in ('mult','multu','div','divu'):break
                if prior.getOpcodeName()=='mtlo':prefix.append(prior);break
            if not prefix:raise ValueError('uninitialized accumulator')
            emit(f'quotient += {a} * {b};')
            if rd:assign(c,'quotient')
            return
        if extended and op in ('mflo','mfhi'):
            for prior in reversed(ops[:i]):
                if prior.isFunctionCall():raise ValueError('clobbered accumulator')
                previous=prior.getOpcodeName()
                if previous in ('madd','maddu','mtlo'):
                    if op=='mfhi':raise ValueError('unmodelled high accumulator')
                    assign(c,'quotient')
                    return
                if previous in ('mult','multu','div','divu'):
                    assign(c,'quotient' if op=='mflo' else 'remainderWord')
                    return
        if extended and op=='por' and rd:
            assign(c,f'{a} | {b}')
            emit(f'upper{rd} = upper{rs} | upper{rt};')
            emit(f'r->wide[{rd}] = r->wide[{rs}] | r->wide[{rt}];')
            return
        if extended and op in ('lq','sq') and not (rs==29 and rt in (*range(16,24),30,31) and not imm%16):
            emit(f'{{ Word address = {offset()};')
            if op=='lq':
                assign(b,'read32(address)')
                emit(f'upper{rt} = read32(address+4);')
                emit(f'r->wide[{rt}] = read32(address+8);')
                emit(f'r->wide[{rt}] |= (unsigned long long)read32(address+12) << 32;')
            else:
                emit(f'write32(address,{b}); write32(address+4,upper{rt});')
                emit(f'write32(address+8,(Word)r->wide[{rt}]);')
                emit(f'write32(address+12,(Word)(r->wide[{rt}] >> 32));')
            emit('}')
            return
        if allow_loops and op in ('ldl','sdl'):
            if (i+1 in targets or i+1>=len(ops) or not rt or (rs==rt and op=='ldl')
                    or (i and (ops[i-1].isBranch() or ops[i-1].isFunctionCall() or ops[i-1].isJrRa()))
                    or pair_end(words,i,targets) is None):
                raise ValueError('unaligned pair')
            pairs.add(pair_end(words,i,targets))
            imm-=7
            low=offset()
            imm+=4
            high=offset()
            if op=='ldl':
                assign(b,f'read32({low})')
                emit(f'upper{rt} = read32({high});')
            else:
                emit(f'write32({low}, {b});')
                emit(f'write32({high}, upper{rt});')
            return
        if (op in ('sd','ld') and rs==29 and rt in (*range(16,24),30,31) and
            (not extended or rt==31 or (op=='sd' and (rt,u) in saves) or
             (op=='ld' and slots.get(imm)==rt))):
            if op=='sd':slots[imm]=rt
            elif slots.get(imm)!=rt:raise ValueError('frame')
            skip.add(i)
            return
        if allow_loops and op in ('sq','lq') and rs==29 and rt in (*range(16,24),30,31) and not imm%16:
            if op=='sq':slots[imm]=('quad',rt)
            elif slots.get(imm)!=('quad',rt):raise ValueError('quad frame')
            skip.add(i)
            return
        if allow_loops and op in ('ld','sd'):
            if op=='ld':
                emit(f'{{ Word address = {offset()};')
                assign(b,'read32(address)')
                emit(f'upper{rt} = read32(address+4); }}')
            else:
                emit(f'write32({offset()}, {b});')
                emit(f'write32({offset()}+4, upper{rt});')
            return
        if allow_loops and op in ('dsll32','dsrl32','dsra32','dsll','dsrl','dsra','dsllv','dsrlv','dsrav'):
            count=f'({a}&63)' if op.endswith('v') else sh+(32 if op.endswith('32') else 0)
            cast='long long' if op.startswith('dsra') else 'unsigned long long'
            sign='<<' if op.startswith('dsll') else '>>'
            emit(f'{{ unsigned long long pair = ((unsigned long long)upper{rt} << 32) | {b};')
            emit(f'pair = ({cast})pair {sign} {count};')
            assign(c,'(Word)pair')
            emit(f'upper{rd} = pair >> 32; }}')
            return
        if op in ('addiu','daddiu'):assign(b,offset())
        elif ee_product and op in ('mult','multu') and rd and (allow_loops or (i and not ops[i-1].isBranch() and not ops[i-1].isFunctionCall() and not ops[i-1].isJrRa())):
            # Only the low word is represented. HI/LO consumers remain unsupported.
            assign(c,f'{a} * {b}')
        elif allow_loops and word&0xffe0f83f==0x46000004:
            assign(k,f'(bits({g}) & 0x7f800000u) ? __builtin_sqrtf(__builtin_fabsf({g})) : 0.0f')
        elif allow_loops and op=='cvt.w.s':
            assign(k,f'asFloat((Word)(Int)__builtin_nearbyintf({f}))')
        elif allow_loops and op in ('div','divu'):
            typ='Int' if op=='div' else 'Word'
            if extended:
                zero=f'((Int){a} < 0 ? 1u : ~0u)' if op=='div' else '~0u'
                emit(f'if (!{b}) {{ quotient={zero}; remainderWord={a}; }}')
                if op=='div':
                    emit(f'else if ({a}==0x80000000u && {b}==~0u) {{ quotient={a}; remainderWord=0; }}')
                emit('else {')
            else:emit(f'if (!{b}) __builtin_trap();')
            divisor=b if b!='0' else '1u'
            emit(f'quotient = ({typ}){a} / ({typ}){divisor};')
            emit(f'remainderWord = ({typ}){a} % ({typ}){divisor};')
            if extended:emit('}')
        elif allow_loops and op in ('mflo','mfhi'):
            if not any(x.getOpcodeName() in ('div','divu') for x in ops[:i]):raise ValueError('other hi/lo')
            if any(x.getOpcodeName() in ('mult','multu') or x.isFunctionCall() for x in ops[:i][::-1][:next(j for j,x in enumerate(ops[:i][::-1]) if x.getOpcodeName() in ('div','divu'))]):raise ValueError('clobbered hi/lo')
            assign(c,'quotient' if op=='mflo' else 'remainderWord')
        elif op=='lui':assign(b,f'0x{u<<16:08x}u')
        elif op in ('ori','xori','andi'):
            sign={'ori':'|','andi':'&','xori':'^'}[op]
            assign(b,f'{a} {sign} 0x{u:x}u')
        elif op in ('daddu','addu','and','or','xor','subu','dsubu','nor','negu'):
            sign={'and':'&','or':'|','xor':'^','addu':'+','daddu':'+','subu':'-','dsubu':'-','negu':'-','nor':'|'}[op]
            val=f'{a} {sign} {b}'
            if op=='nor':val=f'~({val})'
            elif b=='0' and sign in ('+','|','^','-'):val=a
            elif a=='0' and sign in ('+','|','^'):val=b
            assign(c,val)
        elif op in ('slti','sltiu','slt','sltu'):
            cast='(Int)' if not op.endswith('u') else '(Word)'
            right=str(imm) if 'i' in op else b
            assign(b if 'i' in op else c,f'{cast}{a} < {cast}{right}')
        elif op in ('sll','srl','sra','sllv','srlv','srav'):
            right=f'({a} & 31)' if op.endswith('v') else str(sh)
            left='(Int)'+b if op.startswith('sra') else b
            assign(c,f'{left} {"<<" if op.startswith("sll") else ">>"} {right}')
        elif op in ('movn','movz'):
            if extended:
                emit(f'if ({"!" if op=="movz" else ""}{full(rt)}) {{')
                put64(rd,full(rs))
                emit('}')
            else:emit(f'if ({"!" if op=="movz" else ""}{b}) {c} = {a};')
        elif op in ('lw','lwu','lbu','lb','lhu','lh','lwc1'):
            width={'lw':32,'lwu':32,'lbu':8,'lb':8,'lhu':16,'lh':16,'lwc1':32}[op]
            val=f'read{width}({offset()})'
            if op in ('lb','lh'):val=('(signed char)' if op=='lb' else '(short)')+val
            if op=='lwc1':assign(g,'asFloat('+val+')')
            else:assign(b,val)
        elif op in ('sw','sb','sh','swc1'):
            width={'sw':32,'sb':8,'sh':16,'swc1':32}[op]
            val=f'bits({g})' if op=='swc1' else b
            emit(f'write{width}({offset()}, {val});')
        elif op=='mtc1':assign(f,f'asFloat({b})')
        elif op=='mfc1':assign(b,f'bits({f})')
        elif op in ('mov.s','neg.s','abs.s','cvt.s.w'):
            assign(k,{'mov.s':f,'neg.s':'-'+f,'abs.s':f'__builtin_fabsf({f})','cvt.s.w':f'(float)(Int)bits({f})'}[op])
        elif op in ('mul.s','div.s','add.s','sub.s'):
            sign={'mul.s':'*','div.s':'/','add.s':'+','sub.s':'-'}[op]
            assign(k,f'{f} {sign} {g}')
        elif op in ('c.lt.s','c.le.s','c.eq.s'):
            sign={'c.lt.s':'<','c.le.s':'<=','c.eq.s':'=='}[op]
            assign('condition',f'{f} {sign} {g}')
        else:raise ValueError(op)
    early=False
    i=0
    while i<len(ops):
        o=ops[i]; op=o.getOpcodeName()
        if i in targets:lines.append(f'block{i}:')
        if i in back:emit('if (!--fuel) __builtin_trap();')
        if o.isBranch() or op in ('jal','jr'):
            if i+1 in targets or i+1>=len(ops):raise ValueError('slot')
            if op=='jr':
                if tables and i in tables:
                    reg=V[words[i]>>21&31]
                    emit(f'switch ({reg}) {{')
                    for v in sorted(set(tables[i][1])):
                        emit(f'case {v}u: goto block{(v-addr)//4};')
                    emit('default: __builtin_trap(); }')
                    i+=2
                    continue
                if not o.isJrRa():raise ValueError('return')
                expr(i+1)
                if i!=len(ops)-2:
                    padded=allow_loops and any(j>=i+2 and all(x.isNop() for x in ops[i+2:j]) for j in targets)
                    if not ee_product or (i+2 not in targets and not padded):raise ValueError('return')
                    early=True
                    emit('goto finish;')
                else:
                    if early:lines.append('finish:')
                    emit('result(value, bits(answer));')
            elif op=='jal':
                dest=(words[i]&0x3ffffff)*4
                calls[i]=dest
                expr(i+1)
                emit(f'value = invoke(0x{dest:x}u, a,b,c,d, bits(x),bits(y),bits(z),bits(w));')
                emit('answer = asFloat(floatResult());')
            else:
                w=words[i]; a=V[(w>>21)&31]; b=V[(w>>16)&31]
                if extended:a,b=full((w>>21)&31),full((w>>16)&31)
                j=(o.getBranchVramGeneric()-addr)//4
                likely=op.endswith('l')
                m=op[:-1] if likely else op
                cond={'beq':f'{a} == {b}','bne':f'{a} != {b}','beqz':f'!{a}','bnez':a,
                      'blez':f'(Int){a} <= 0','bgtz':f'(Int){a} > 0','bltz':f'(Int){a} < 0',
                      'bgez':f'(Int){a} >= 0','bc1t':'condition','bc1f':'!condition','b':'1'}.get(m)
                if not cond:raise ValueError(op)
                if extended:cond=cond.replace('(Int)','(long long)')
                if likely:
                    emit(f'if ({cond}) {{')
                    expr(i+1)
                    emit(f'goto block{j}; }}')
                elif ops[i+1].isNop():emit(f'if ({cond}) goto block{j};')
                else:
                    emit(f'take = !!({cond});' if extended else f'take = {cond};')
                    expr(i+1)
                    emit(f'if (take) goto block{j};')
            i+=2
        else:
            expr(i);i+=1
    text='\n'.join(lines)
    used=set(re.findall(r'\b\w+\b',text))
    if used.intersection(('link','k0','k1','gp')):raise ValueError('special')
    locals_=[v for v in V[1:4]+V[12:]+['take','condition'] if v in used]
    floats=[v for v in F if v in used and v not in F[12:16]]
    head=f'__attribute__((export_name("unit{idx}"))) void unit{idx}(Word a,Word b,Word c,Word d,Word arg4,Word arg5,Word arg6,Word arg7,float x,float y,float z,float w) {{\n'
    head+='    Word '+', '.join(v+(' = 0x3f08000u' if v=='frame' else ' = 0') for v in locals_)+';\n'
    head+='    float '+', '.join(v+' = 0' for v in floats)+';\n'
    return head+text+'\n}\n',skip,calls


def build(root,zig):
    stats=Counter()
    blocks={}
    for i,r,body in inputs(root):
        if not int(r['anchor']) or len(body)>640:continue
        try:
            src,skip,calls=recover(i,body,int(r['address']))
        except ValueError as e:
            stats[str(e)]+=1;continue
        blocks[i]=src
    print(len(blocks),stats.most_common(15),flush=True)
    ids=list(blocks)
    for offset in range(0,len(ids),400):
        batch=offset//400
        path=WIDE/f'group{batch}.c'
        path.write_text(HEADER+''.join(blocks[i] for i in ids[offset:offset+400]))
        subprocess.run([zig,'cc','-target','wasm32-freestanding','-O2','-Werror','-ffp-contract=off','-c',str(path),'-o',str(path.with_suffix('.o'))],check=True)
        subprocess.run([zig,'wasm-ld','--no-entry','--allow-undefined',str(path.with_suffix('.o')),'-o',str(path.with_suffix('.wasm'))],check=True)
    (WIDE/'ids.txt').write_text('\n'.join(map(str,ids)))


if __name__=='__main__':
    build(Path(sys.argv[1]),sys.argv[2])
