"""Behavior checks on four independently compiled objects, SCUS_975.58."""
import sys
from pathlib import Path
from struct import pack, unpack_from, pack_into
from elftools.elf.elffile import ELFFile
from unicorn import (Uc, UC_ARCH_MIPS, UC_MODE_MIPS64, UC_HOOK_CODE,
                     UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
from unicorn.mips_const import (UC_MIPS_REG_A0, UC_MIPS_REG_A1, UC_MIPS_REG_RA,
                                UC_MIPS_REG_A2, UC_MIPS_REG_A3,
                                UC_MIPS_REG_V0, UC_MIPS_REG_LO, UC_MIPS_REG_0)
from hundred import OUT, subjects, render

BASE, DONE = 0x800000, 0x810000
IDS = (1, 47, 81, 91)


def machine(body, ee, cpu_model=None):
    vm = Uc(UC_ARCH_MIPS, UC_MODE_MIPS64)
    if cpu_model is not None:
        vm.ctl_set_cpu_model(cpu_model)
    code = bytearray(body)
    copy_lo = {}
    if ee:
        for k in range(0, len(body), 4):
            word, = unpack_from("<I", body, k)
            if word & 0xfc0007ff == 0x18 and word >> 11 & 31:
                copy_lo[BASE+k+4] = UC_MIPS_REG_0 + ((word >> 11) & 31)
                pack_into("<I", code, k, word & ~(31 << 11))
    vm.mem_map(BASE, 4096, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(BASE, bytes(code))
    vm.mem_map(DONE, 4096, UC_PROT_READ | UC_PROT_EXEC)
    for addr in (0x1e84000, 0x1f65000, 0x200000, 0x18c000, 0x1f8c000):
        vm.mem_map(addr, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
    writes = []
    hit = []

    def trace(cpu, pc, size, _):
        if pc == DONE:
            hit.append(pc)
            cpu.emu_stop()
        elif not BASE <= pc < BASE+len(body):
            raise RuntimeError("unexpected jump")
        elif pc in copy_lo:
            cpu.reg_write(copy_lo[pc], cpu.reg_read(UC_MIPS_REG_LO))

    vm.hook_add(UC_HOOK_CODE, trace)
    vm.hook_add(UC_HOOK_MEM_WRITE, lambda cpu, op, addr, n, val, ctx:
                writes.append((addr, n, val & ((1 << (n*8))-1))))
    context = vm.context_save()

    def run(a, b, initial, c=0, d=0):
        vm.context_restore(context)
        vm.reg_write(UC_MIPS_REG_A0, a)
        vm.reg_write(UC_MIPS_REG_A1, b)
        vm.reg_write(UC_MIPS_REG_A2, c)
        vm.reg_write(UC_MIPS_REG_A3, d)
        vm.reg_write(UC_MIPS_REG_RA, DONE)
        for addr, data in initial:
            vm.mem_write(addr, data)
        hit.clear()
        writes.clear()
        vm.emu_start(BASE, DONE+4, count=64)
        if not hit:
            raise RuntimeError("no return")
        return vm.reg_read(UC_MIPS_REG_V0) & 0xffffffff, sorted(writes)
    return run, len(copy_lo)


def case(idx, i):
    if idx == 1:
        a, b = i % 256, i // 256
        return 0, 0, [(0x1e84272, bytes([a,b]))], int(11 <= a <= 17 and b == 2), []
    if idx == 47:
        addr = 0x200000 + (i % 64)*64
        slot = i // 64 % 8
        ins = [(0x1f65270, pack("<I", addr)), (0x1f65264, pack("<I", slot)),
               (addr, bytes([i % 256])*64), (0x1f65268, bytes(8))]
        matrix = [(addr+4*j,4,0x3f800000 if j%5==0 else 0) for j in range(16)]
        return 0, 0, ins, None, [(0x1f65268+slot,1,1)] + matrix
    if idx == 81:
        return i, 0, [], 12*i+0xffc78, []
    a, b = i % 32, i // 32
    table = pack("<512I", *(0x80000000 + i*512 + j for j in range(512)))
    offset = a*12+b*48
    return a, b, [(0x18cf34, table)], unpack_from("<I", table, offset)[0], []


def check(idx, subject):
    _, _, addr, name, body = subject
    folder = OUT/f"{idx:03}"
    if (folder/"in.s").read_text() != render(addr, body):
        raise ValueError("stale inputs")
    with (folder/"unit.o").open("rb") as f:
        obj = ELFFile(f)
        if any(obj.get_section_by_name(n) is not None for n in (".rel.text", ".rela.text")):
            raise ValueError("unresolved relocations")
        compiled = obj.get_section_by_name(".text").data()
    old, count = machine(body, idx in (81,91))
    new, _ = machine(compiled, False)
    if count != {81:1,91:2}.get(idx,0):
        raise ValueError("unexpected MULT count")
    for i in range(1024):
        a,b,ins,value,writes = case(idx, i)
        for label, run in (("input", old), ("compiled", new)):
            ret, stores = run(a,b,ins)
            if (value is not None and ret != value) or stores != sorted(writes):
                raise ValueError((idx,i,label,ret,value,stores))
    print(f"{idx:03} {name} {len(body)} -> {len(compiled)} bytes, MULT={count}, 1024 OK")


if __name__ == "__main__":
    for idx, subject in enumerate(subjects(Path(sys.argv[1])),1):
        if idx in IDS:
            check(idx,subject)
        if idx == max(IDS):
            break
