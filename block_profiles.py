"""Merge discovered profiles into a new run while preserving earlier passing modes."""
from block_graph import LINK,WIDE
from pathlib import Path
import json

def merge():
    modes={}
    for folder in ('links01','links01-long','links01-final',None):
        source=WIDE.parent/folder if folder else Path(__file__).parent
        for rel in (('modes.json','candidate_modes.json','campaign/winners.json','pairs/winners.json','extra/profiles.json','mixed/winners.json','fields/winners.json')
                    if folder else ('block01-profiles.json',)):
            path=source/rel
            if not path.exists():continue
            for idx,mode in json.loads(path.read_text()).items():
                group=mode if isinstance(mode,list) else [mode]
                if not idx.isdecimal() or len(group)!=(2 if isinstance(mode,list) else 1) or any(type(v)!=int or not (0<=v<0x100800 or 0x200000<=v<0x300000 or 0x40000000<=v<0x48000000) for v in group):
                    raise ValueError('bad profile')
                if rel.endswith('winners.json') or rel=='extra/profiles.json':modes[idx]=mode
                else:modes.setdefault(idx,mode)
    for key in ('2358','3276','2617','2227','3823','4745','2878','2879'):modes.pop(key,None)
    LINK.mkdir(parents=True,exist_ok=True)
    tmp=LINK/'modes.tmp'
    tmp.write_text(json.dumps(modes,indent=2,sort_keys=True))
    tmp.replace(LINK/'modes.json')
    print(len(modes),'input profiles, rerun full differential verification')


if __name__=='__main__':merge()
