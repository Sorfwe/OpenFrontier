"""Compare linked chains on private capture-backed data with generated arguments."""
from pathlib import Path
import argparse,csv,json,hashlib,gc
from block_graph import LINK,resolve,BOOT
from block_link import linked_source,reachable
from block_run import prepare,UcError
from block_campaign import check
from pcsx2_capture import PRIVATE,EE,word,match_boot
from pilot import boot
import block_virtual as virtual


def compare(root,folder,use_objects=False,units=None,bundle=None,relocated=False):
    from block_proof import fingerprint
    signature=fingerprint(LINK/'verification.json')
    report=json.loads((folder/'report.json').read_text())
    snapshot=(folder/'ee.bin').read_bytes()
    if len(snapshot)!=EE or hashlib.sha256(snapshot).hexdigest()!=folder.name:raise ValueError('bad capture')
    _,start,text=boot(root/BOOT)
    match_boot(snapshot,start,text)
    if bundle is None:bundle=resolve(root)
    if linked_source(bundle)!=(LINK/'linked.c').read_text():raise ValueError('stale source')
    roots,nodes,graph,_,_,closed=bundle
    bases={BOOT:0}
    for m in report['modules']:
        key='BIN/'+m['module']
        if key in bases or m['base'] in bases.values():raise ValueError('ambiguous module')
        bases[key]=m['base']
    dest=folder/('objects' if use_objects else 'compare')
    binary=LINK/'linked.wasm'
    info=None
    with (LINK/'block01.csv').open() as f:
        passed={r['id'] for r in csv.DictReader(f) if r['status']=='pass'}
    if relocated:
        from pcsx2_reloc import relocate,compile_image
        mapped,info=relocate(root,bundle,bases,snapshot,passed)
        print('Relocation',info,flush=True)
        if not info['accepted']:raise ValueError('no usable live code')
        binary=compile_image(mapped,root.resolve().parent/'compiler/ziglang/zig.exe')
        nodes=mapped[1]
        dest=dest/'relocated'
    if units:dest=dest/'selected'
    dest.mkdir(exist_ok=True,parents=True)
    objects=None
    if use_objects:
        from pcsx2_objects import pool_for
        objects,items=pool_for(snapshot,report['modules'])
        (dest/'tables.json').write_text(json.dumps(items,indent=2))
        if not objects:
            print(folder.name[:12],'skipped, no candidate objects',flush=True)
            return None
    results={}
    failures={}
    reads={}
    rows=[]
    def flush():
        if not rows:return
        results.update(check(rows,dest,binary))
        failures.update(json.loads((dest/'diagnostics.json').read_text()))
        rows.clear()
        gc.collect()
    for k in sorted(roots.keys()&closed):
        idx=roots[k]['id']
        if k[0] not in bases or idx not in passed or (units and idx not in units):continue
        # Require every direct instruction of the linked graph at its live base.
        locations=reachable(graph,[k])
        if any(t[0] not in bases for t in locations):continue
        if relocated and k not in mapped[-1]:
            results[idx]='unmapped';continue
        if any(word(snapshot,bases[t[0]]+t[1]+4*j)!=(0x0c000000|((bases[u[0]]+u[1])>>2))
               for t in locations for j,u in graph[t].items()
               if t!=(BOOT,0x1e21bc8) and (t,j)!=((BOOT,0x1e21c78),20) and (t,j) not in virtual.SITES):
            results[idx]='unmapped';continue
        try:
            inputs=range(64) if relocated and idx=='2358' else objects
            cases,sites,mult=prepare(k,nodes,graph,unit=idx,snapshot=snapshot,objects=inputs)
            reads[idx]=sum(len(item[2]) for item in cases if len(item)>2)
            rows.append([idx,cases,sites,mult])
        except (ValueError,UcError) as exc:
            results[idx]='reference'
            failures[idx]=str(exc)
        if len(rows)>=8:flush()
    flush()
    from collections import Counter
    if signature!=fingerprint(LINK/'verification.json'):raise ValueError('changed build')
    summary=dict(digest=folder.name,counts=dict(Counter(results.values())),
                 verification=signature,
                 binary=fingerprint(binary),objects=use_objects,relocation=info,
                 skipped=sorted((units or set())-results.keys()),
                 read_passes=sum(status=='pass' and reads.get(i,0)>0 for i,status in results.items()),
                 initial_words=reads,results=results,failures=failures)
    (dest/'report.json').write_text(json.dumps(summary,indent=2))
    print(folder.name[:12],summary['counts'],'passes with RAM reads',summary['read_passes'],flush=True)
    if units:
        for idx in sorted(units):
            print(idx,results.get(idx,'unavailable'),reads.get(idx,0),'initial words',failures.get(idx,''))
    return summary


def main():
    from block_proof import verify
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('captures',nargs='*')
    parser.add_argument('--live',action='store_true')
    parser.add_argument('--objects',action='store_true')
    parser.add_argument('--relocated',action='store_true')
    parser.add_argument('--units',help='Comma-separated caller IDs')
    args=parser.parse_intermixed_args()
    units=set(args.units.split(',')) if args.units else None
    if units and not all(i.isdecimal() for i in units):parser.error('invalid IDs')
    if args.live==bool(args.captures):parser.error('choose --live or saved capture prefixes')
    verify(LINK)
    if args.live:
        from pcsx2_live import sample,Guest
        from pcsx2_capture import save_ram
        guest=Guest(args.root.resolve().parent)
        try:data=sample(guest,args.root)
        finally:guest.close()
        save_ram(data,args.root)
        args.captures=[hashlib.sha256(data).hexdigest()]
    bundle=resolve(args.root)
    for prefix in args.captures:
        if len(prefix)<6 or any(c not in '0123456789abcdef' for c in prefix):
            parser.error('expected a lowercase digest prefix')
        matches=[p for p in PRIVATE.glob(prefix+'*') if (p/'ee.bin').is_file()]
        if len(matches)!=1:parser.error('unknown or ambiguous capture '+prefix)
        compare(args.root,matches[0],args.objects,units,bundle,args.relocated)
    verify(LINK)


if __name__=='__main__':main()
