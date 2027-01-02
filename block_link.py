"""Build real, direct C calls for closed dependency graphs of block 1."""
from block_graph import LINK,resolve,report,STRIDE,EXTENDED
from wide_c import V,F,HEADER
from pathlib import Path
import re,sys,subprocess

def reachable(graph,roots):
    pending=list(roots)
    seen=set()
    while pending:
        key=pending.pop()
        if key in seen:continue
        seen.add(key)
        pending.extend(graph[key].values())
    return seen


def linked_source(bundle):
    roots,nodes,graph,_,_,closed=bundle
    selected=sorted(closed & roots.keys())
    used=sorted(reachable(graph,selected))
    upper=['upper'+str(i) for i in range(32)]
    names=V[1:]+F+upper
    variables=re.compile(r'\b('+'|'.join(names)+r')\b')
    header=HEADER.split('__attribute__((import_module("env"))) extern Word invoke')[0]
    source=[header, 'extern void observe(Word);','extern void result(Word,Word);','extern void cacheEvent(Word,Word);',
            'typedef struct { Word '+','.join(V[1:]+upper)+'; float '+','.join(F)+'; } Context;']
    if EXTENDED:source[-1]=source[-1].replace('} Context;', 'unsigned long long wide[32]; } Context;')
    for key in used:
        source.append(f'static void sub{nodes[key][0]}(Context *r);')
    for key in used:
        i,body,code,skip=nodes[key]
        spills=sorted({V[(body[j*4+2]&31)] for j in skip if (body[j*4+2]&31)!=31})
        source.append(f'static __attribute__((noinline)) void sub{i}(Context *r) {{')
        source.append("    Word take=0, condition=0, fuel=4097, quotient=0, remainderWord=0;")
        for name in spills:source.append(f'    Word keep_{name}=r->{name};')
        if EXTENDED:
            for name in spills:
                reg=V.index(name)
                source.append(f'    Word hi{reg}=r->upper{reg}; unsigned long long quad{reg}=r->wide[{reg}];')
        targets=iter(sorted(graph[key].items()))
        lines=code.splitlines()[3:-1]
        for line in lines:
            if 'value = invoke(' in line:
                j,t=next(targets)
                source.append(f'    observe({i*(STRIDE//4)+j}u); sub{nodes[t][0]}(r);')
            elif 'floatResult()' in line or 'result(value,' in line:continue
            else:source.append(variables.sub(lambda m:'r->'+m[0],line))
        if next(targets,None) is not None:raise ValueError("missing call")
        for name in spills:source.append(f'    r->{name}=keep_{name};')
        if EXTENDED:
            for name in spills:
                reg=V.index(name)
                source.append(f'    r->upper{reg}=hi{reg}; r->wide[{reg}]=quad{reg};')
        source.append('    return; }')
    for key in selected:
        idx=roots[key]['id']
        source.append(f'''__attribute__((export_name("unit{idx}")))
void entry{idx}(Word a,Word b,Word c,Word d,Word e,Word f,Word g,Word h,float x,float y,float z,float w) {{
    Context t={{.frame=0x3f08000u,.a=a,.b=b,.c=c,.d=d,.arg4=e,.arg5=f,.arg6=g,.arg7=h,.x=x,.y=y,.z=z,.w=w}};
    {''.join(f't.upper{reg}=(Word)((Int)t.{V[reg]}>>31);' for reg in range(4,12))}
    sub{nodes[key][0]}(&t);
    result(t.value,bits(t.answer));
}}''')
    text='\n'.join(source)
    if 'invoke(' in text or 'floatResult(' in text:raise ValueError('mock in build')
    return text


def build(bundle,zig):
    text=linked_source(bundle)
    src=LINK/'linked.c'
    src.write_text(text,encoding='ascii')
    obj=LINK/'linked.o'
    subprocess.run([zig,'cc','-target','wasm32-freestanding','-O2','-Werror','-ffp-contract=off','-c',str(src),'-o',str(obj)],check=True)
    subprocess.run([zig,'wasm-ld','--no-entry','--allow-undefined',str(obj),'-o',str(LINK/'linked.wasm')],check=True)


if __name__=='__main__':
    bundle=resolve(Path(sys.argv[1]))
    report(bundle)
    build(bundle,sys.argv[2])
