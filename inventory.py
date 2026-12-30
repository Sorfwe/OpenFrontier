"""Count variants in the bounded local REL sample frame, not all game functions."""
from pathlib import Path
import struct, sys
from hashlib import sha256
from rel_sample import candidates


def counts(root):
    raw, relocated, coarse = set(),set(),set()
    places = size = 0
    for p in sorted((root/"BIN").glob("*.REL")):
        data=p.read_bytes()
        h=struct.unpack_from("<15I",data)
        masked=bytearray(data)
        # Normalise operand fields only at fixups documented for SNR2.
        def clear(i, kind):
            if kind in (5,6):
                masked[i:i+2]=bytes(2)
            elif kind==4:
                masked[i:i+4]=bytes((0,0,0,data[i+3]&252))
            elif kind==2:
                masked[i:i+4]=bytes(4)
            else:
                raise ValueError(kind)
        for site,info,_ in struct.iter_unpack("<IIi",data[h[1]:h[3]]):
            clear(site,info&255)
        pos=h[13]
        site=0
        while pos<h[11]:
            tag=data[pos]
            pos+=1
            if tag<4:
                site,=struct.unpack_from("<I",data,pos)
                pos+=4
                if not site:
                    break
            else:
                site+=tag&252
            clear(site,(6,5,4,2)[tag&3])
        for start,n,shape in candidates(data):
            places+=1
            size+=n
            raw.add(sha256(data[start:start+n]).digest())
            relocated.add(sha256(masked[start:start+n]).digest())
            coarse.add(sha256(struct.pack(f"<{len(shape)}I",*shape)).digest())
    return dict(placements=places,bytes=size,distinct=len(raw),masked=len(relocated),coarse=len(coarse))


if __name__=="__main__":
    print(counts(Path(sys.argv[1])))
