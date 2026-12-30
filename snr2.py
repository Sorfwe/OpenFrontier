"""Independent metadata reader for the SNR2 layout documented by OpenRAC."""
import struct


def symbols(f, size):
    # No code execution or relocation. Limit work on unfamiliar inputs.
    header = f.read(60)
    if len(header) != 60:
        raise ValueError("short header")
    words = struct.unpack("<15I", header)
    rel, nrel, table, count = words[1:5]
    end = table + 12 * count
    declared = words[11]
    if header[:4] != b"SNR2" or declared > size:
        raise ValueError("signature or length mismatch")
    if declared != size:
        if size % 32768 or size - declared >= 32768:
            raise ValueError("unsupported alignment")
        f.seek(declared)
        padding = f.read(size - declared)
        if len(padding) != size - declared or any(padding):
            raise ValueError("bad alignment padding")
        size = declared
    if rel < 60 or rel + 12 * nrel != table or end > size or not 0 < count <= 100000:
        raise ValueError("unsupported table bounds")
    if words[13] and not end <= words[13] <= size:
        raise ValueError("packed stream outside expected range")
    if nrel > 1000000:
        raise ValueError("too many relocations")
    f.seek(rel)
    for start in range(0, nrel, 4096):
        length = min(4096, nrel - start) * 12
        block = f.read(length)
        if len(block) != length:
            raise ValueError("truncated relocation table")
        for site, info, _ in struct.iter_unpack("<IIi", block):
            if site >= rel or info >> 8 >= count:
                raise ValueError("relocation outside module or symbol table")
    f.seek(table)
    rows = f.read(12 * count)
    if len(rows) != 12 * count:
        raise ValueError("truncated symbol table")
    imports, exports = set(), set()
    for offset, value, *_ in struct.iter_unpack("<IIHBB", rows):
        if not 60 <= offset < rel or value >= rel:
            raise ValueError("unexpected symbol offset")
        f.seek(offset)
        name, sep, _ = f.read(min(256, rel - offset)).partition(bytes(1))
        if not sep or (value and not name):
            raise ValueError("unsupported symbol name")
        if name:
            (exports if value else imports).add(name.decode("ascii"))
    return imports, exports
