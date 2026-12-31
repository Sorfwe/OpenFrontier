"""Specialize ps2fioClose to the observed close callback. Reject other targets."""
from hashlib import sha256
from struct import pack_into,unpack_from
from block_seek import ENTRY,TABLE,FILE

WRAPPER=0x1e21c78
BACKEND=0x1e25f10
SITE=20
WRAPPER_HASH='46dcb62f66c49e62f8c2c1c60d5c1d4cc7d31123cfa24a426a16f341d5c7dd76'
BACKEND_HASH='acb8f636bcaabc1d429bd25e88286edad4f65ee0d4668f775b70be7d7ef575b1'
UNITS=('2203','2229','2245')

def observed(ram):
    return (unpack_from('<I',ram,TABLE+32)[0]==BACKEND and
            sha256(ram[BACKEND:BACKEND+28]).hexdigest()==BACKEND_HASH and
            sha256(ram[WRAPPER:WRAPPER+124]).hexdigest()==WRAPPER_HASH)

def decode(index,original):
    from wide_c import recover
    if sha256(original).hexdigest()!=WRAPPER_HASH:raise ValueError('different close wrapper')
    data=bytearray(original)
    pack_into('<I',data,SITE*4,0x0c000000|BACKEND//4)
    code,skip,calls=recover(index,bytes(data),WRAPPER,ee_product=True,allow_loops=True,extended=True)
    marker='    value = invoke(0x1e25f10u,'
    if code.count(marker)!=1 or calls.get(SITE)!=BACKEND:raise ValueError('close dispatch')
    code=code.replace(marker,'    if (value != 0x1e25f10u) __builtin_trap();\n'+marker)
    return code,skip,calls


def fixture(unit,seed,args,initial):
    slot=seed%18
    args[0]=slot+int(unit in ('2203','2245'))
    # The wrapper also removes the descriptor from an array of eight-byte records.
    initial[0x1e40000-0xf48]=seed%5
    for j in range(seed%5):
        initial[0x1f60a40+8*j]=(slot+j)%16
        initial[0x1f60a44+8*j]=seed+j
    if slot>=16:return
    handle=(seed//3)%8
    state=(seed//5)%7
    initial[ENTRY+8*slot]=TABLE
    initial[ENTRY+8*slot+4]=(0 if state==1 else 1<<16)|(8 if state==2 else handle)
    initial[TABLE+32]=0 if state==3 else BACKEND
    initial[FILE+16*handle+12]=0 if state==4 else 1
