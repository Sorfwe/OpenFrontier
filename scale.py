"""Heuristic return-site diversity. Does not claim function boundaries."""
from collections import Counter
from pathlib import Path
import struct
import sys
import re
from pilot import boot, ROOT
from snr2 import symbols
import json


def analyze(root):
    names, _, text = boot(root/"SCUS_975.58")
    common = set(json.loads((ROOT/"baseline.json").read_text())["shared"])
    windows = {16:set(), 32:set(), 64:set()}
    metrics = Counter()
    imports = set()
    for path in sorted((root/"BIN").glob("*.REL")):
        d = path.read_bytes()
        with path.open("rb") as f:
            imp, exp = symbols(f, len(d))
        imports.update(imp)
        h = struct.unpack_from("<15I", d)
        calls = [o for o,info,_ in struct.iter_unpack("<IIi",d[h[1]:h[3]]) if info & 255 == 4]
        limit = max(calls)+8
        metrics.update(modules=1, file_bytes=len(d), bytes_to_last_jump=limit-256,
                       padding=len(d)-h[11], exports=len(exp))
        for m in re.compile(b"\x08\x00\xe0\x03").finditer(d,256,limit):
            i = m.start()
            if i % 4:
                continue
            metrics["returns"] += 1
            for n, group in windows.items():
                if i+8-n < 256:
                    continue
                # Keep opcode and registers, drop jump targets and immediate values.
                group.add(tuple((x >> 26 if x >> 26 in (2,3) else
                                 x if x >> 26 == 0 else x & 0xffff0000)
                                for x, in struct.iter_unpack("<I",d[i+8-n:i+8])))
    metrics.update(boot_bytes=len(text), boot_names=len(names), imports=len(imports),
                   imports_in_boot=len(imports & names.keys()), common_imports=len(imports & common),
                   common_boot=len(common & names.keys()), common_union=len(common & (imports | names.keys())))
    return dict(metrics=metrics, windows={n:len(g) for n,g in windows.items()})


if __name__ == "__main__":
    print(json.dumps(analyze(Path(sys.argv[1])), indent=2))
