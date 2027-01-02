"""Read a local PCSX2 state without extracting the archive or changing emulator settings."""
import argparse
import csv
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import struct
import time
from zipfile import ZipFile, BadZipFile, ZIP_STORED, ZIP_DEFLATED
import zlib

EE=32*1024*1024
BOOT="SCUS_975.58"
MEMBER="eeMemory.bin"
SERIAL="SCUS-97558"
PRIVATE=Path(__file__).resolve().parent/"local"/"captures"


def crc_of_elf(path):
    raw=path.read_bytes()
    crc=0
    for word, in struct.iter_unpack("<I",raw[:len(raw)//4*4]):
        crc^=word
    return f"{crc:08X}"


def read_state(path,expected=EE):
    if path.stat().st_size>512*1024*1024:
        raise ValueError("oversized archive")
    with ZipFile(path) as archive:
        matches=[x for x in archive.infolist() if x.filename==MEMBER]
        if len(matches)!=1:raise ValueError("expected one EE memory member")
        m=matches[0]
        if (m.flag_bits&1 or m.file_size!=expected or not 0<m.compress_size<=expected+1024*1024):
            raise ValueError("unsupported size or encrypted member")
        if m.compress_type in (ZIP_STORED, ZIP_DEFLATED):
            raw=archive.read(m)
        elif m.compress_type==93:
            import zstandard as zstd
            with path.open("rb") as f:
                f.seek(m.header_offset)
                header=f.read(30)
                if len(header)!=30 or header[:4]!=b'PK\x03\x04' or struct.unpack_from('<H',header,8)[0]!=93:
                    raise ValueError("bad local header")
                n,x=struct.unpack_from('<HH',header,26)
                if f.read(n)!=MEMBER.encode():raise ValueError("wrong member")
                f.seek(x,1)
                stream=f.read(m.compress_size)
            if len(stream)!=m.compress_size:raise ValueError("truncated frame")
            try:
                size=zstd.frame_content_size(stream)
                if size not in (-1,expected):raise ValueError("wrong frame size")
                if zstd.get_frame_parameters(stream).window_size>64*1024*1024:
                    raise ValueError("oversized Zstandard window")
                raw=zstd.ZstdDecompressor(max_window_size=64*1024*1024).decompress(
                    stream,max_output_size=expected,allow_extra_data=False)
            except zstd.ZstdError as exc:
                raise ValueError("invalid Zstandard data") from exc
        else:raise ValueError(f"unsupported ZIP method {m.compress_type}")
        if len(raw)!=expected or zlib.crc32(raw)!=m.CRC:raise ValueError("bad memory checksum")
        return raw


def word(ram,address):
    if address<0 or address+4>len(ram) or address%4:
        raise ValueError("invalid word address")
    return struct.unpack_from('<I',ram,address)[0]


def physical(value):
    if value>>28 not in (0,2,3,8,10):return None
    p=value&0x1fffffff
    return p if 4096<=p<EE and not p%4 else None


def match_boot(ram,base,text):
    offsets=range(0,len(text)-64,4096)
    checks=[i for i in offsets if len(set(text[i:i+64]))>=10]
    hits=sum(ram[base+i:base+i+64]==text[i:i+64] for i in checks)
    if len(checks)<6 or hits*4<len(checks)*3:
        raise ValueError(f"wrong or not yet loaded boot executable ({hits}/{len(checks)})")
    return [hits,len(checks)]


def module_probes(data,norm,limit):
    samples=[]
    for j in range(12):
        start=256+j*(limit-256)//12
        stop=256+(j+1)*(limit-256)//12
        for i in range((start+3)&~3,stop-64,4):
            chunk=data[i:i+64]
            if chunk==norm[i:i+64] and len(set(chunk))>=18:
                samples.append((i,chunk))
                break
    return samples


def locate(ram,samples):
    if len(samples)<6:return []
    candidates=set()
    for offset,chunk in samples[::3]:
        pos=0
        for _ in range(32):
            found=ram.find(chunk,pos)
            if found<0:break
            base=found-offset
            if base>=0 and base%4==0:candidates.add(base)
            pos=found+1
    result=[]
    for base in sorted(candidates):
        hits=sum(ram[base+i:base+i+len(c)]==c for i,c in samples)
        if hits>=6 and hits*4>=len(samples)*3:
            result.append(dict(base=base,hits=hits,total=len(samples)))
    return result


@lru_cache(maxsize=4)
def module_index(root):
    index={}
    for path in sorted((root/'BIN').glob('*.REL')):
        with path.open('rb') as f:header=f.read(48)
        index.setdefault(struct.unpack('<12I',header),[]).append(path)
    return index


@lru_cache(maxsize=32)
def probes(path):
    from survey import masked
    data=path.read_bytes()
    return module_probes(data,masked(data),word(data,28))


def loaded_modules(root,ram):
    index=module_index(root)
    pos=0
    while True:
        base=ram.find(b'SNR2',pos)
        if base<0 or base+48>len(ram):return
        pos=base+4
        if base%4:continue
        header=list(struct.unpack_from('<12I',ram,base))
        for i in (1,3,5,6,7,8):header[i]-=base
        for path in index.get(tuple(header),[]):
            samples=probes(path)
            hits=sum(ram[base+i:base+i+64]==chunk for i,chunk in samples)
            if hits>=6 and hits*4>=len(samples)*3:
                yield dict(module=path.name,limit=header[7],base=base,hits=hits,total=len(samples))


def handles(ram):
    # Descriptor base and callback offsets observed in ps2fioRead and ps2fioLseek.
    active=[]
    for slot in range(16):
        entry=0x1fcc328+slot*8
        table=physical(word(ram,entry))
        if not word(ram,entry+4)>>16 or table is None or table+32>EE:continue
        active.append(dict(slot=slot,table=table,read=physical(word(ram,table+20)),
                           seek=physical(word(ram,table+28))))
    return active


def direct_calls(ram,modules,observations=None):
    """Check only fully located endpoints. Never infer a module from a call."""
    inventory=PRIVATE.parent/'links01'/'sites.csv'
    if not inventory.is_file():return {}
    grouped={}
    for m in modules:
        grouped.setdefault(m['base'],[]).append(m['module'])
    bases={BOOT:[0]}
    for base,mods in grouped.items():
        if len(mods)==1:bases.setdefault('BIN/'+mods[0],[]).append(base)
    result={'match':0,'missing':0,'different':0,'differences':[]}
    with inventory.open() as f:
        for r in csv.DictReader(f):
            source=bases.get(r['source'],[])
            target=bases.get(r['target_module'],[])
            if len(source)!=1 or len(target)!=1:
                result['missing']+=1
                continue
            pc=source[0]+int(r['site'],16)
            dest=target[0]+int(r['destination'],16)
            if pc<0 or pc+4>len(ram) or dest<0 or dest>=len(ram):
                result['missing']+=1
                continue
            w=word(ram,pc)
            matches=w>>26==3 and (w&0x3ffffff)*4==dest
            if observations is not None:
                site=(r['source'],int(r['site'],16))
                observations.setdefault(site,set()).add('match' if matches else 'different')
            if matches:
                result['match']+=1
            else:
                result['different']+=1
                result['differences'].append(dict(caller=r['caller'],pc=pc,expected=dest))
    return result


def analyze(root,ram):
    from pilot import boot
    names,start,text=boot(root/BOOT)
    verified=match_boot(ram,start,text)
    modules=list(loaded_modules(root,ram))
    symbols={v:k for k,v in names.items() if start<=v<start+len(text)}
    callbacks=handles(ram)
    for h in callbacks:
        for key in ('read','seek'):
            dest=h[key]
            if dest in symbols:h[key+'_symbol']=symbols[dest]
    return dict(schema=2,boot_checks=verified,modules=modules,descriptors=callbacks,
                direct_calls=direct_calls(ram,modules),
                elf_crc=crc_of_elf(root/BOOT),serial=SERIAL)


def summarize(root):
    observations={}
    states=[]
    crc=crc_of_elf(root/BOOT)
    for path in sorted(PRIVATE.glob('*/report.json')):
        report=json.loads(path.read_text())
        if report['serial']!=SERIAL or report['elf_crc']!=crc:continue
        ram=path.with_name('ee.bin').read_bytes()
        if len(ram)!=EE or hashlib.sha256(ram).hexdigest()!=path.parent.name:
            raise ValueError('invalid cached memory: '+str(path))
        if report.get('schema')!=2:
            report=dict(sha256=path.parent.name,**analyze(root,ram))
            tmp=path.with_suffix('.tmp')
            tmp.write_text(json.dumps(report,indent=2))
            tmp.replace(path)
        counts=direct_calls(ram,report['modules'],observations)
        states.append(dict(digest=path.parent.name,modules=report['modules'],
                           descriptors=report['descriptors'],calls=counts))
    conflicts=[dict(source=s,site=hex(i),results=sorted(values))
               for (s,i),values in sorted(observations.items()) if 'different' in values]
    matched=len(observations)-len(conflicts)
    summary=dict(serial=SERIAL,elf_crc=crc,states=states,unique_matching_sites=matched,
                 sites_with_differences=conflicts)
    from tempfile import NamedTemporaryFile
    with NamedTemporaryFile(dir=PRIVATE,delete=False) as f:
        temp=Path(f.name)
    temp.write_text(json.dumps(summary,indent=2))
    temp.replace(PRIVATE/'summary.json')
    print('Snapshots:',len(states),'unique matching sites:',matched,'discrepancies:',len(conflicts),flush=True)


def capture(path,root):
    before=path.stat()
    ram=read_state(path)
    if path.stat().st_mtime_ns!=before.st_mtime_ns:raise ValueError("state changed while reading")
    save_ram(ram,root)


def save_ram(ram,root):
    key=hashlib.sha256(ram).hexdigest()
    folder=PRIVATE/key
    if not (folder/'report.json').exists():
        report=analyze(root,ram)
        folder.mkdir(exist_ok=True,parents=True)
        for name,data in [('ee.bin',ram),('report.json',json.dumps(dict(sha256=key,**report),indent=2).encode())]:
            temp=folder/(name+'.tmp')
            temp.write_bytes(data)
            temp.replace(folder/name)
    print('Captured',key[:16],folder/'report.json',flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('source',type=Path)
    parser.add_argument('--watch',action='store_true')
    args=parser.parse_args()
    if not args.source.exists():parser.error("missing input")
    if args.source.is_file():
        capture(args.source,args.root)
        summarize(args.root)
        return
    prefix=f'{SERIAL} ({crc_of_elf(args.root/BOOT)})'
    print('Waiting for',prefix,'in',args.source,flush=True)
    done=set()
    while True:
        changed=False
        for p in args.source.glob('*.p2s'):
            if not p.name.upper().startswith(prefix+'.'):continue
            key=None
            try:
                st=p.stat()
                key=(p.name,st.st_size,st.st_mtime_ns)
                if key in done or (args.watch and time.time()-st.st_mtime<2):continue
                capture(p,args.root)
                changed=True
                done.add(key)
            except (OSError,ValueError,BadZipFile) as e:
                if not args.watch:raise
                print('Not imported:',p.name,e,flush=True)
                if key and isinstance(e,ValueError):done.add(key)
        if changed:summarize(args.root)
        if not args.watch:return
        time.sleep(2)


if __name__=='__main__':main()
