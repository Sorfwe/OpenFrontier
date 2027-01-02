"""SCUS-97558 seek path. Only the observed disc backend is supported."""
from pathlib import Path
from functools import lru_cache
import hashlib,json,struct

WRAPPER=0x1e21bc8
READ_WRAPPER=0x1e21b68
READ_BACKEND=0x1e25d38
READ_WRAPPER_HASH='2e792697106b5f0777098a8dcf8b5c3f69d0cf806ab251753fdd6bc0e8650ae0'
READ_BACKEND_HASH='bf02cf06f5f2808771666f4bc1d05d1cbe8e142187fa675ecb604a23f798bbf3'
BACKEND=0x1e25f30
TABLE=0x1fd4f00
ENTRY=0x1fcc328
FILE=0x1fd5030
WRAPPER_HASH='cda2f41972184a8e5f4cd27cc31bb90aab3f57a9c3c005f2b942941b696dedaa'
BACKEND_HASH='0f3482bd9cebcd7a733f11b238db5e197a1c57c4f8c3a4151bb026428e933a34'


def body(code):
    return 'void seek(void) {\n    Word value;\n    float answer;\n'+code+'\n}'


def read_wrapper():
    return body("""
    frame -= 16;
    value = -9u;
    if (a < 16) {
        Word entry = 0x1fcc328u + a*8;
        if (read16(entry+6)) {
            Word table = read32(entry);
            value = read32(table+20);
            if (value) {
                if (value != 0x1e25d38u) __builtin_trap();
                a = (short)read16(entry+4);
                value = invoke();
            } else value = -48u;
        }
    }
    frame += 16;""")


def wrapper():
    return body("""
    frame -= 16;
    value = -9u;
    if (a < 16) {
        Word entry = 0x1fcc328u + a*8;
        if (read16(entry+6)) {
            Word table = read32(entry);
            a = (short)read16(entry+4);
            value = read32(table+28);
            if (value != 0x1e25f30u) __builtin_trap();
            value = invoke();
        }
    }
    frame += 16;""")


def backend():
    return body("""
    value = -9u;
    if (a < 8) {
        Word record = 0x1fd5030u + 16*a;
        if (read16(record+12)) {
            Word pos = record+4;
            long long delta = (Int)b;
            if (c == 0) {
                Word file = read32(record);
                Word size = read32(file+20);
                if (delta < 0 || delta > size) { value = -22u; return; }
                write32(pos,b);
            } else if (c == 1) {
                Word file = read32(record);
                Word current = read32(pos);
                Word size = read32(file+20);
                long long next = current + delta;
                Word old = read32(pos);
                if (next < 0 || next > size) { value = -22u; return; }
                write32(pos,old+b);
            } else if (c == 2) {
                if (delta > 0) { value = -22u; return; }
                Word file = read32(record);
                Word size = read32(file+20);
                long long next = size + delta;
                Word length = read32(file+20);
                if (next < 0) { value = -22u; return; }
                write32(pos,length+b);
            }
            value = read32(pos);
        }
    }""")


@lru_cache(maxsize=1)
def observations():
    from pcsx2_capture import PRIVATE,handles,word,EE
    found=[]
    for path in sorted(PRIVATE.glob('*/report.json')):
        if not json.loads(path.read_text()).get('descriptors'):continue
        data=path.with_name('ee.bin').read_bytes()
        if len(data)!=EE or hashlib.sha256(data).hexdigest()!=path.parent.name:raise ValueError('bad capture')
        if any(hashlib.sha256(data[a:a+n]).hexdigest()!=h for a,n,h in
               ((WRAPPER,80,WRAPPER_HASH),(BACKEND,280,BACKEND_HASH),
                (READ_WRAPPER,92,READ_WRAPPER_HASH),(READ_BACKEND,468,READ_BACKEND_HASH))):continue
        for fd in handles(data):
            if fd['slot'] or fd['table']!=TABLE or fd['seek']!=BACKEND or fd['read']!=READ_BACKEND:continue
            if word(data,ENTRY+4)!=65536 or not word(data,FILE+12)&65535:continue
            p=word(data,FILE)
            if p%4 or not 4096<=p<=EE-24:continue
            size=word(data,p+20)
            if 0<size<0x40000000:
                found.append({i:word(data,i) for i in [ENTRY,ENTRY+4,TABLE+20,TABLE+28,FILE,FILE+4,FILE+8,FILE+12,p+16,p+20,ENTRY+8,ENTRY+12]})
    return found


def fixture(seed,args):
    rows=observations()
    if not rows:raise ValueError('need captured seek descriptor')
    data=rows[seed%len(rows)].copy()
    size=data[data[FILE]+20]
    n=seed//4
    args[0]=[0,0,0,0,0,0,0,0,1,16][n%10]
    args[1]=[0,1,-1,size,-size,size+1,-size-1,seed][n%8]&0xffffffff
    args[2]=seed%4
    return data
