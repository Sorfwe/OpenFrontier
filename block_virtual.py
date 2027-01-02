"""Guard selected 1001.REL virtual dispatch by exact loaded code and slot addresses."""
from functools import lru_cache
from hashlib import sha256
from struct import pack_into,unpack_from
from pcsx2_capture import EE,PRIVATE

MODULE='BIN/1001.REL'
BASE=0x8a6680
FIND=0x2be18
CHANGE=0x2be88
SIGNATURES={
    FIND:'706cc4cc8e011308e86d485156c850c250c41dd68c0085f589810ae8fa6c42d9',
    CHANGE:'41b2bdc005ab19cf1cf48f11eeb7683425b1b3df97553584287c351d29131708'
}
# site -> (target register, vtable address, slot, method offset)
SITES={
    ((MODULE,FIND),10):(2,0xa553a8,20,0x120610),
    ((MODULE,CHANGE),12):(3,0xa54420,76,0x12d0d0),
    ((MODULE,CHANGE),21):(3,0xa437f8,36,0x3af90)
}
METHODS={
    0x120610:(8,'d0104be8864d140c153180ec336f57fe44d129d4bbc0ae6dd89c3ff8e961dd5a'),
    0x12d0d0:(8,'d35555c87985724a621bf7f65e8a906ca25f4b3b38ff733ce5296e4bfbc53045'),
    0x3af90:(28,'a07efa552dbfac61f2d912db1e85db1b24e3c12c3ea9b2f252da4686dc5387fe')
}

def observed(ram):
    if len(ram)!=EE:return False
    for offset,length in ((FIND,88),(CHANGE,112)):
        if sha256(ram[BASE+offset:BASE+offset+length]).hexdigest()!=SIGNATURES[offset]:return False
    for reg,table,slot,target in SITES.values():
        if unpack_from('<II',ram,table+slot-4)!=(0,BASE+target):return False
        size,digest=METHODS[target]
        if sha256(ram[BASE+target:BASE+target+size]).hexdigest()!=digest:return False
    return True

@lru_cache(1)
def available():
    for path in sorted(PRIVATE.glob('*/ee.bin')):
        if path.stat().st_size!=EE:continue
        ram=path.read_bytes()
        if observed(ram) and sha256(ram).hexdigest()==path.parent.name:return True
    return False


def decode(index,key,body):
    from wide_c import recover,V
    if sha256(body).hexdigest()!=SIGNATURES[key[1]]:raise ValueError('unknown virtual dispatch')
    data=bytearray(body)
    for (k,i),(reg,table,slot,target) in SITES.items():
        if k!=key:continue
        if unpack_from('<I',body,4*i)[0]!=(reg<<21|31<<11|9):raise ValueError('expected jalr')
        pack_into('<I',data,4*i,0x0c000000|target//4)
    code,skip,calls=recover(index,bytes(data),key[1],ee_product=True,allow_loops=True,extended=True)
    for i,target in calls.items():
        reg,table,slot,expected=SITES[key,i]
        marker=f'    value = invoke(0x{target:x}u,'
        if target!=expected or code.count(marker)!=1:raise ValueError('wrong method')
        code=code.replace(marker,f'    if ({V[reg]}!={BASE+target}u) __builtin_trap();\n'+marker)
    return code,skip,calls


def fixture(seed,args,initial):
    owner=0x2400000
    obj=0x2410000
    initial.update({args[0]+4:owner,owner:obj if seed%7 else 0,owner+20:0x2420000})
    for j in range(3):
        item=obj+j*64
        initial.update({item:item+64 if j<2 else 0,item+8:0xa553a8,item+16:int(seed%4==j)})
    initial.update({0xa553a8+16:0,0xa553a8+20:BASE+0x120610})
    initial.update({0x2420344:4 if seed%3 else 0,0x2420094:0x200 if seed%5 else 0,
                    0x24203bc:0,0x2420264:0x2430000,0x2430048:0x2440000,
                    0x24400ac:0x2450000,0x2450004:0x2460000,0x2450008:0,
                    0x2460028:0x3f800000 if seed%2 else 0})

def transition(seed,args,initial):
    state=0x2500000
    old=0x2600000
    new=state+0xf18
    initial.update({args[0]+4:0x2400000,0x2400014:state,
                    state+0xf04:old if seed%3 else 0,
                    old+8:0xa54420,old+12:seed%2,new+8:0xa437f8,
                    new+4:0x2400000,state+0x3bc:0x2700000})
    for (k,i),(_,table,slot,target) in SITES.items():
        if k[1]==CHANGE:
            initial[table+slot-4]=0
            initial[table+slot]=BASE+target
