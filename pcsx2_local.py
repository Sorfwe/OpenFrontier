"""Portable local launcher. Running it starts PCSX2 and observes its state folder."""
from pathlib import Path
import subprocess
import sys
import pcsx2_capture as cap


def launch(work,option=None):
    app=work/'pcsx2'/'app'
    exe=app/'pcsx2-qt.exe'
    disc=work/'tlf.iso'
    root=work/'tlf'
    states=app/'sstates'
    for path in (exe,disc,root/cap.BOOT,states):
        if not path.exists():raise FileNotFoundError(path)
    bios=[p for p in (app/'bios').iterdir() if p.is_file() and p.stat().st_size>=4*1024*1024]
    print("PCSX2 portable",app)
    print("Disc:",cap.SERIAL,cap.crc_of_elf(root/cap.BOOT))
    print("BIOS candidates:",len(bios))
    print("Game states:",len(list(states.glob(cap.SERIAL+'*.p2s'))))
    if option in ('--live','--monitor'):
        from pcsx2_live import Guest,watch
        guest=Guest(work)
        try:
            watch(guest,root,180 if option=='--monitor' else 0,12)
        finally:
            guest.close()
        return
    if option=='--check':
        subprocess.run([exe,'-portable','-testconfig'],cwd=app,check=True)
        return
    if option is not None and option not in ('--scan','--watch'):
        cap.capture(Path(option),root)
        cap.summarize(root)
        return
    if option in ('--scan','--watch'):
        sys.argv=['capture',str(root),str(states)]
        if option=='--watch':sys.argv.append('--watch')
    else:
        if not bios:
            print("Place your own dumped PS2 BIOS in",app/'bios')
            print("Then launch again. No BIOS was found.")
            return
        print("Press F1 in PCSX2 to capture. F2 selects a new slot. Close this window to stop watching.")
        subprocess.Popen([exe,'-portable','-nofullscreen','--',disc],cwd=app)
        sys.argv=['capture',str(root),str(states),'--watch']
    cap.main()


if __name__=='__main__':
    launch(Path(sys.argv[1]).resolve(),sys.argv[2] if len(sys.argv)>2 else None)
