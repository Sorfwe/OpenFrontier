"""Deterministic pre-decompiler sample of SCUS_975.58 SNR2 procedures."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from, unpack

JR_RA = 0x03e00008
SEED = b"OpenFrontier/97558/rel/1"
BANDS = [(16, 64), (68, 144), (148, 320), (324, 640), (644, 2048)]


def local_targets(data):
    """Read kind-2 packed fixups, retaining only local JAL destinations."""
    header = unpack_from("<15I", data)
    end, limit, pos = header[1], header[11], header[13]
    if data[:4] != b"SNR2" or not 256 < end <= pos < limit <= len(data):
        raise ValueError("invalid SNR2 layout")
    site = 0
    targets = set()
    while pos < limit:
        tag = data[pos]
        pos += 1
        if tag < 4:
            if pos+4 > limit:
                raise ValueError("truncated fixup")
            site, = unpack_from("<I", data, pos)
            pos += 4
            if not site:
                return sorted(targets)
        else:
            site += tag & 252
        if not 60 <= site <= end-4 or site % 4:
            raise ValueError("bad fixup site")
        if tag & 3 == 2:
            inst, = unpack_from("<I", data, site)
            addr = (inst & 0x3ffffff) * 4
            if inst >> 26 == 3 and 256 <= addr < end:
                targets.add(addr)
    raise ValueError("no packed terminator")


def candidates(data):
    points = local_targets(data)
    for start, stop in zip(points, points[1:]):
        if not 16 <= stop - start <= 2060:
            continue
        words = unpack(f"<{(stop-start)//4}I", data[start:stop])
        if JR_RA not in words:
            continue
        size = len(words) - words[::-1].index(JR_RA) + 1
        if size > len(words) or len(words)-size > 3 or any(words[size:]):
            continue
        words = words[:size]
        jumps = set()
        for i, w in enumerate(words):
            op = w >> 26
            if op in (4,5,6,7,20,21,22,23) or (op == 1 and (w>>16)&31 in (0,1,2,3)) or (op == 17 and (w>>21)&31 == 8):
                target = i+1+((w & 65535)^32768)-32768
                if not 0 <= target < size:
                    break
                jumps.add(target)
            if op == 2 or (op == 0 and w & 63 == 8 and w != JR_RA):
                break
        else:
            if any(w == JR_RA and i+2 not in jumps for i,w in enumerate(words[:-2])):
                continue
            shape = tuple(w >> 26 if w >> 26 == 3 else w if w >> 26 == 0
                          else w & 0xffff0000 for w in words)
            yield start, 4*size, shape


def select(root):
    root = Path(root)
    paths = sorted((root/"BIN").glob("*.REL"),
                   key=lambda p: sha256(SEED + p.name.encode()).digest())
    result, used = [], set()
    for path in paths:
        lo, hi = BANDS[len(result) % len(BANDS)]
        rel = path.relative_to(root).as_posix()
        opts = [(sha256(SEED + rel.encode() + off.to_bytes(4, "little")).digest(),
                 off, size, shape) for off, size, shape in candidates(path.read_bytes())
                if lo <= size <= hi and shape not in used]
        if opts:
            _, off, size, shape = min(opts)
            used.add(shape)
            result.append((rel, off, size))
        if len(result) == 20:
            return result
    raise ValueError("insufficient distinct candidates")


if __name__ == "__main__":
    import sys
    for name, off, size in select(Path(sys.argv[1])):
        print(f"{name} 0x{off:06X} {size}")
