"""Read only the guest EE RAM exported by the workspace's PCSX2 (64-bit Windows)."""
import argparse,ctypes as c,json,subprocess,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pcsx2_capture as cap


class Guest:
    def __init__(self,work):
        import pefile
        exe=(work/'pcsx2/app/pcsx2-qt.exe').resolve()
        query="""Get-Process -Name pcsx2-qt | ForEach-Object {
        [PSCustomObject]@{path=$_.Path;pid=$_.Id;base=$_.MainModule.BaseAddress}
        } | ConvertTo-Json -Compress"""
        info=json.loads(subprocess.check_output(['powershell','-NoProfile','-Command',query],text=True) or '[]')
        candidates=[i for i in (info if isinstance(info,list) else [info]) if Path(i['path'])==exe]
        if len(candidates)!=1:raise RuntimeError('Expected one running portable PCSX2')
        item=candidates[0]
        with pefile.PE(str(exe),fast_load=True) as pe:
            pe.parse_data_directories(directories=[0])
            rva,=[x.address for x in pe.DIRECTORY_ENTRY_EXPORT.symbols if x.name==b'EEmem' and not x.forwarder]
        self.api=c.WinDLL('kernel32',use_last_error=True)
        self.api.OpenProcess.restype=c.c_void_p
        self.handle=c.c_void_p(self.api.OpenProcess(0x1010,0,item['pid']))
        if not self.handle:raise c.WinError(c.get_last_error())
        try:
            path=c.create_unicode_buffer(32768)
            if not self.api.QueryFullProcessImageNameW(self.handle,0,path,c.byref(c.c_ulong(len(path)))) or Path(path.value)!=exe:
                raise RuntimeError('PCSX2 path changed')
            self.ptr=item['base']+rva
            self.base=self.pointer()
            if not self.base:raise RuntimeError('No EE RAM')
        except Exception:
            self.close()
            raise

    def close(self):
        self.api.CloseHandle(self.handle)

    def _read(self,address,n):
        buf=c.create_string_buffer(n)
        count=c.c_size_t()
        if not self.api.ReadProcessMemory(self.handle,c.c_void_p(address),buf,c.c_size_t(n),c.byref(count)) or count.value!=n:
            raise c.WinError(c.get_last_error())
        return buf.raw

    def pointer(self):
        return int.from_bytes(self._read(self.ptr,8),'little')

    def read(self,offset,n):
        if not 0<=offset<offset+n<=cap.EE or self.pointer()!=self.base:
            raise ValueError('invalid EE range or emulator restarted')
        return self._read(self.base+offset,n)


def sample(guest,root):
    from pilot import boot
    _,start,text=boot(root/cap.BOOT)
    data=guest.read(0,cap.EE)
    cap.match_boot(data,start,text)
    return data


def watch(guest,root,seconds,limit):
    # Poll just the file table and a FRONTEND code window. Analyse in
    # another thread so that a slow REL survey cannot hide a transition.
    spans=[(0x1fcc328,128),(9070208+512,64)]
    deadline=time.monotonic()+seconds
    prev=None
    futures=[]
    with ThreadPoolExecutor(max_workers=1) as pool:
        while True:
            now=tuple(guest.read(a,n) for a,n in spans)
            if now!=prev and sum(not f.done() for f in futures)<3:
                data=sample(guest,root)
                prev=tuple(data[a:a+n] for a,n in spans)
                futures.append(pool.submit(cap.save_ram,data,root))
                print('Sample',len(futures),'open slots',len(cap.handles(data)),flush=True)
            if len(futures)>=limit or time.monotonic()>=deadline:break
            time.sleep(.02)
        for f in futures:f.result()
    cap.summarize(root)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work',type=Path)
    parser.add_argument('--seconds',type=int,default=0,choices=range(0,7201),metavar='0..7200')
    parser.add_argument('--limit',type=int,default=4)
    args=parser.parse_args()
    if not 1<=args.limit<=32:parser.error('limit must be 1..32')
    root=args.work/'tlf'
    guest=Guest(args.work)
    try:
        watch(guest,root,args.seconds,args.limit)
    finally:
        guest.close()


if __name__=='__main__':main()
