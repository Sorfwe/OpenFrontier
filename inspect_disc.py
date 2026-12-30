"""Read only metadata from a mounted PS2 disc or directory. Never execute disc files."""
import argparse
import json
import re
import struct
from collections import Counter
from pathlib import Path
from snr2 import symbols

ROOT = Path(__file__).resolve().parent


def inspect(root, reference=()):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected mounted disc root or directory")
    counts = Counter()
    signals = []
    boot = None
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
            continue
        name = path.relative_to(root).as_posix()
        size = path.stat().st_size
        counts[path.suffix.lower() or "(none)"] += 1
        with path.open("rb") as f:
            data = f.read(4096 if name.upper() == "SYSTEM.CNF" else 64)
        if name.upper() == "SYSTEM.CNF":
            match = re.search(rb"(?im)^\s*BOOT2\s*=\s*cdrom0:[\\/]+([^;\r\n]+)", data)
            if match:
                boot = match[1].decode("ascii", "replace").strip().replace("\\", "/")
        kind = next((s for s in ("SNR2", "HIG!") if data.startswith(s.encode())), None)
        item = dict(path=name, size=size, signature=kind)
        if kind == "SNR2":
            try:
                with path.open("rb") as stream:
                    imports, exports = symbols(stream, size)
                item.update(import_names=len(imports), export_names=len(exports),
                            common_imports=sorted(imports.intersection(reference)),
                            common_exports=sorted(exports.intersection(reference)))
            except ValueError as exc:
                item["unsupported"] = str(exc)
        if data.startswith(b"\x7fELF"):
            item["signature"] = "ELF"
            if len(data) >= 52 and data[4:6] == b"\x01\x01":
                item.update(elf32_le=True, machine=struct.unpack_from("<H", data, 18)[0],
                            entry=hex(struct.unpack_from("<I", data, 24)[0]))
        if item["signature"] or path.suffix.lower() in (".rel", ".wad"):
            signals.append(item)
    return dict(boot2=boot, extensions=dict(sorted(counts.items())), candidates=signals)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    baseline = json.loads((ROOT / "baseline.json").read_text(encoding="utf8"))
    report = inspect(args.directory, set(baseline["shared"]))
    output = Path(__file__).resolve().parent / "local" / "disc.json"
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(output)
