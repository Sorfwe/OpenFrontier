"""Recover local jump tables only when every entry has an SNR2 pointer fixup."""
from struct import unpack_from,unpack

class FrameSlots(set):
    def __init__(self,slots,tables):
        super().__init__(slots)
        self.tables=tables


def decode(body,start,image,tags):
    words=unpack('<%dI'%(len(body)//4),body)
    out={}
    for i,w in enumerate(words):
        if w&0xfc1fffff!=8 or w==0x03e00008:continue
        if i<7 or i+1>=len(words) or words[i+1]!=0:raise ValueError('jump delay')
        high,shift=i-5,i-4
        if words[high]>>26!=15:high,shift=shift,high
        top,scale,low,add,load=words[high],words[shift],*words[i-3:i]
        base=top>>16&31
        index=scale>>16&31
        temp=scale>>11&31
        target=w>>21&31
        if not all((base,index,temp,target)) or base==temp:raise ValueError('jump registers')
        if (top>>21!=15<<5 or scale&0xffe007ff!=128 or low>>16!=(9<<10|base<<5|base)
            or add!=(temp<<21|base<<16|temp<<11|33)
            or load!=(35<<26|temp<<21|target<<16)
            or tags.get(start+4*high)!=1 or tags.get(start+4*(i-3))!=0):
            raise ValueError('jump sequence')
        bound=i-7 if words[i-7]>>26==11 else i-8
        if bound<0:raise ValueError('jump guard')
        test,branch=words[bound:bound+2]
        if (test>>21!=11<<5|index or branch>>16!=4<<10|(test>>16&31)<<5
            or not 1<=test&65535<=256 or bound+2+(branch&65535)<=i+1):
            raise ValueError('jump guard')
        pos=((top&65535)<<16)+((low&65535)^32768)-32768
        addresses=range(pos,pos+4*(test&65535),4)
        if not all(tags.get(a)==3 for a in addresses):raise ValueError('jump fixup')
        values=tuple(unpack_from('<I',image,a)[0] for a in addresses)
        if not all(start+(i+2)*4<=v<start+len(body) and not v%4 for v in values):
            raise ValueError('jump outside body')
        out[i]=(pos,values)
    return out


def relocate(tables,ram,base):
    mapped={}
    for i,(pos,entries) in tables.items():
        actual=unpack_from('<%dI'%len(entries),ram,base+pos)
        if actual!=tuple(base+v for v in entries):raise ValueError('live jump targets')
        mapped[i]=(base+pos,actual)
    return mapped
