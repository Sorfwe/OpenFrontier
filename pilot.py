"""Read PS2 boot metadata and prepare private assembly for m2c."""
import argparse
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_MIPS, CS_MODE_MIPS64
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent
PICKS = ("MEMCARD_SetWideScreenToMemcard", "MEMCARD_GetWideScreenFromMemcard",
         "IsFull", "MCPI_SetExitFlag", "MCPI_ClearExitFlag", "MCPI_GetExitFlags",
         "BufferCacheInUse", "LLSOUND_HasDDXBeenProcessed")


def boot(path):
    with path.open("rb") as f:
        elf = ELFFile(f)
        sec = elf.get_section_by_name(".sndata")
        data, base = sec.data(), sec["sh_addr"]
        code = elf.get_section_by_name(".text")
        text, start = code.data(), code["sh_addr"]
    head = struct.unpack_from("<15I", data)
    rel, tab = head[1]-base, head[3]-base
    if (data[:4] != b"SNR2" or rel < 60 or rel+12*head[2] != tab
            or not tab+12*head[4] <= head[11] <= len(data)):
        raise ValueError("unsupported boot layout")
    names = {}
    for i in range(head[4]):
        addr, value = struct.unpack_from("<II", data, tab+i*12)
        off = addr-base
        if not 60 <= off < rel:
            raise ValueError("name pointer")
        raw, sep, _ = data[off:min(off+256, rel)].partition(b"\0")
        if not sep:
            raise ValueError("name length")
        name = raw.decode("ascii")
        if name in names:
            raise ValueError("ambiguous name")
        names[name] = value
    return names, start, text


def sample(path):
    names, start, text = boot(path)
    points = sorted((a, n) for n, a in names.items() if start <= a < start+len(text))
    for (addr, name), (end, _) in zip(points, points[1:]):
        key = name.split("__")[0]
        if key in PICKS:
            body = text[addr-start:end-start]
            if body.endswith(bytes(4)) and body[-8:-4] == bytes.fromhex("0800e003"):
                pass  # nop in return delay slot
            elif body.endswith(bytes(4)):
                body = body[:-4]
            yield key, addr, body


def assembly(key, addr, body):
    ops = list(Cs(CS_ARCH_MIPS, CS_MODE_MIPS64).disasm(body, addr))
    if len(ops)*4 != len(body) or ops[-2].mnemonic != "jr":
        raise ValueError(key)
    lines = [".text", "glabel "+key]
    for inst in ops:
        args = inst.op_str
        if inst.mnemonic in ("bnez", "beqz"):
            args = re.sub(r"0x([0-9a-f]+)$", r".L\1", args)
        lines.extend([f".L{inst.address:x}:", f"  {inst.mnemonic} {args}"])
    return "\n".join(lines)+"\n"


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("elf", type=Path)
    cli.add_argument("m2c", type=Path)
    args = cli.parse_args()
    out = ROOT/"local"
    out.mkdir(exist_ok=True)
    names, start, text = boot(args.elf)
    common = set(json.loads((ROOT/"baseline.json").read_text())["shared"]) & names.keys()
    print("names, text names, common:", len(names),
          sum(start <= a < start+len(text) for a in names.values()), len(common))
    entries = list(sample(args.elf))
    if sorted(x[0] for x in entries) != sorted(PICKS):
        raise ValueError("unexpected sample set")
    asm = out/"sample.s"
    asm.write_text("\n".join(assembly(*x) for x in entries), encoding="ascii")
    result = subprocess.run([sys.executable, str(args.m2c), "-t", "mipsee-gcc-c", str(asm)],
                            capture_output=True, text=True)
    (out/"raw.c").write_text(result.stdout, encoding="utf8")
    print(result.stderr[:600], result.stdout[:1400])
    sys.exit(result.returncode)
