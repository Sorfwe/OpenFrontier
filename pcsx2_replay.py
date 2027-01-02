"""Generate a private PCSX2 v1 input recording from a local save and a frame script."""
from pathlib import Path
import argparse,struct,shutil
import pcsx2_capture as cap

BUTTONS={'idle':(0,0,None),'start':(0,8,None),'cross':(1,64,12),
         'up':(0,16,8),'down':(0,64,9),'left':(0,128,7),'right':(0,32,6),
         'circle':(1,32,11),'triangle':(1,16,10),'square':(1,128,13)}


def pad(action):
    data=bytearray([255,255]+[127]*4+[0]*12)
    group,bit,pressure=BUTTONS[action]
    data[group]&=255-bit
    if pressure is not None:data[pressure]=255
    return data


def recording(actions):
    frames=bytearray()
    for action in actions:
        name,n=action.split('=')
        count=int(n)
        if not 1<=count<=36000-len(frames)//36:raise ValueError('invalid length')
        frames.extend((pad(name)+pad('idle'))*count)
    return struct.pack('<B50s255s255sIIB',1,b'PCSX2-v2.8.2',b'OpenFrontier',
                       b'Jak and Daxter - The Lost Frontier',len(frames)//36,0,1)+frames


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('state',type=Path)
    p.add_argument('name')
    p.add_argument('actions',nargs='+')
    args=p.parse_args()
    if not args.name.isalnum():p.error('use a short alphanumeric name')
    dest=cap.PRIVATE/'replays'
    dest.mkdir(exist_ok=True,parents=True)
    movie=dest/(args.name+'.p2m2')
    state=Path(str(movie)+'_SaveState.p2s')
    contents=recording(args.actions)
    cap.read_state(args.state)
    if movie.exists() or state.exists():raise FileExistsError(movie)
    with args.state.open('rb') as src,state.open('xb') as out:shutil.copyfileobj(src,out)
    with movie.open('xb') as out:out.write(contents)
    print(movie)


if __name__=='__main__':main()
