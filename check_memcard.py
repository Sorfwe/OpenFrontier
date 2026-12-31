"""Local-only follow-up on three boot exports, separate from the 100-row sample."""
import argparse
from pathlib import Path
from struct import pack

from unicorn.mips_const import UC_CPU_MIPS64_5KC
from check_subset import machine
from elftools.elf.elffile import ELFFile
from hundred import OUT, TARGET, boot, decode, measure

EXPORTS = (
    ("MEMCARD_Idle__Fv", 0x1DE8120, 28),
    ("MEMCARD_Busy__Fv", 0x1DE8140, 16),
    ("MEMCARD_SetHeroMode__FUi", 0x1DE8198, 36),
)


def cases(name):
    if name == "MEMCARD_Idle__Fv":
        for i in range(65536):
            lo, hi = divmod(i, 256)
            data = bytes((lo ^ 255, lo, hi ^ 255, hi))
            yield 0, [(0x1E84270, data)], int(lo == hi == 0), []
    elif name == "MEMCARD_Busy__Fv":
        for word in (0, 0xffffffff, *(1 << i for i in range(32))):
            yield 0, [(0x1E8426C, pack("<I", word))], int(word != 0), []
    elif name == "MEMCARD_SetHeroMode__FUi":
        addr = 0x1E842C4
        for before in range(256):
            for arg in (0, 1, 2, 0x80000000, 0xffffffff):
                after = before | 4 if arg else before & ~4
                yield arg, [(addr, bytes([before]))], None, [(addr, 1, after)]
    else:
        raise ValueError(name)


def run_exports(exports, first, vectors):
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("root", "m2c", "zig"):
        parser.add_argument(key, type=lambda s: Path(s).resolve(strict=True))
    args = parser.parse_args()
    names, start, text = boot(args.root / TARGET)
    for index, (name, addr, size) in enumerate(exports, first):
        if names.get(name) != addr:
            raise ValueError(f"wrong build: {name}")
        body = text[addr-start:addr-start+size]
        ops = decode(body, addr)
        if len(body) != size or [i for i, op in enumerate(ops) if op.isJrRa()] != [len(ops)-2]:
            raise ValueError(f"unexpected return boundary: {name}")
        row = measure(index, ("boot", TARGET, addr, name, body), args, None)
        if not row["strict"]:
            raise ValueError(f"check local logs for {name}")
        with (OUT / str(index) / "unit.o").open("rb") as stream:
            obj = ELFFile(stream)
            if any(obj.get_section_by_name(s) is not None for s in (".rel.text", ".rela.text")):
                raise ValueError("unresolved relocations")
            compiled = obj.get_section_by_name(".text").data()
        runs = [machine(code, False, UC_CPU_MIPS64_5KC)[0] for code in (body, compiled)]
        for count, (args4, memory, expected, writes) in enumerate(vectors(name), 1):
            # PS2 integer arguments are sign-extended to the register width.
            a, b, c, d = (x if x < 2**31 else x - 2**32 for x in args4)
            for label, run in zip(("original", "compiled"), runs):
                result, stores = run(a, b, memory, c, d)
                if stores != writes or (expected is not None and result != expected):
                    raise ValueError((name, count, label, result, stores))
        print(name, size, len(compiled), "equal", row["equal"], "cases", count)


if __name__ == "__main__":
    def vectors(name):
        for arg, memory, expected, writes in cases(name):
            yield (arg, 0, 0, 0), memory, expected, writes

    run_exports(EXPORTS, 101, vectors)
