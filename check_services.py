"""Exercise captured scheduler routines with boundary cases on private copies."""
import struct,sys
from pathlib import Path
from block_services import Scheduler,samples,SPECS,THREAD,WAIT,POLL,TABLE,CURRENT

def check():
    machine=Scheduler()
    calls=blocked=0
    ids=set()
    for ram in samples():
        def load(a):return struct.unpack_from('<I',ram,a)[0]
        thread=load(CURRENT)
        ids.add(thread)
        access,regs=machine.run(THREAD,0,load)
        if access!=[(1,CURRENT,thread)] or regs[2]!=thread:raise ValueError('thread mismatch')
        for handle in (*range(256),256,0xffffffffffffffff):
            for service in (POLL,WAIT):
                addr=TABLE+handle*32+4
                count=load(addr) if handle<256 else None
                try:access,regs=machine.run(service,handle,load)
                except ValueError as exc:
                    if count!=0 or service!=WAIT or str(exc)!='semaphore would block':raise
                    blocked+=1
                    continue
                if service==WAIT and count==0:raise ValueError('missed block')
                valid=count is not None and 0<count<0x80000000
                target=handle if valid else 0xffffffffffffffff
                expected=[(1,addr,count)] if count is not None else []
                if valid:expected.append((2,addr,count-1))
                if regs[2]!=target or access!=expected:raise ValueError('semaphore mismatch')
                calls+=1
    print(len(samples()),'snapshots,',len(ids),'thread IDs,',calls,'nonblocking probes,',blocked,'blocked waits')

if __name__=='__main__':check()
