"""Recount research coverage from local boot metadata and recorded checks."""
import csv
from decimal import Decimal, ROUND_HALF_UP
import sys
from pathlib import Path


def main(root):
    from check_subset import IDS
    from check_memcard import EXPORTS as card
    from check_reverb import EXPORTS as sound
    from hundred import TARGET, boot

    names, start, text = boot(root / TARGET)
    exports = {x for x in names.values() if start <= x < start + len(text)}
    with Path(__file__).with_name("results").joinpath("hundred.csv").open() as f:
        sample = [row for row in csv.DictReader(f) if int(row["id"]) in IDS]
    checked = {(r["source"], int(r["address"], 16)) for r in sample}
    checked.update((TARGET, addr) for _, addr, _ in card + sound)
    boot_checked = {addr for source, addr in checked if source == TARGET}
    if not boot_checked <= exports or len(sample) != len(IDS):
        raise ValueError("check input build and sample IDs")
    from survey import OUT, digest
    from functools import lru_cache

    @lru_cache(maxsize=6)
    def read_module(source):
        return (root / source).read_bytes()

    report = OUT / "verified.csv"
    if report.exists():
        with report.open() as f:
            rows = list(csv.DictReader(f))
        for field in ("sha256", "masked", "object_sha256"):
            if len({r[field] for r in rows}) != len(rows):
                raise ValueError(f"duplicate {field}")
        for r in rows:
            src, addr, n = r["source"], int(r["address"],16), int(r["size"])
            body = text[addr-start:addr-start+n] if src == TARGET else read_module(src)[addr:addr+n]
            if (digest(body) != r["sha256"] or (src,addr) in checked
                    or int(r["cases"]) != 256 or r["strict"] != "1"
                    or min(int(r["distinct0"]),int(r["distinct811"])) < 2):
                raise ValueError("invalid survey result")
            checked.add((src,addr))
        print("Survey pairs:", len(rows), "exact:", sum(int(r["exact"]) for r in rows))
    else:
        print("No local survey report, counting earlier checks only")
    expanded = OUT.parent / "wide" / "verified.csv"
    if expanded.exists():
        if not report.exists():
            raise ValueError("missing original survey")
        seen = {r[k] for r in rows for k in ("sha256", "masked")}
        with expanded.open() as f:
            extended = list(csv.DictReader(f))
        for r in extended:
            src, addr, n = r["source"], int(r["address"]), int(r["size"])
            body = text[addr-start:addr-start+n] if src == TARGET else read_module(src)[addr:addr+n]
            keys = {r[k] for k in ("sha256", "masked", "source_hash", "object_sha256")}
            if (digest(body) != r["sha256"] or (src,addr) in checked or seen & keys
                    or r["anchor"] != "1" or int(r["cases"]) != 256
                    or min(int(r["distinct0"]),int(r["distinct811"])) < 2):
                raise ValueError("invalid expanded survey result")
            checked.add((src,addr))
            seen.update(keys)
        print("Additional C traces:", len(extended),
              "using mocked calls:",sum(int(r["calls"])>0 for r in extended))
    boot_checked = {addr for source, addr in checked if source == TARGET} & exports
    if (OUT.parent/"links01"/"status.json").exists():
        from block_status import audit
        state=audit(root)
        print("Block 01 linked callers: {passed}/{total}, direct sites: {checked}/{sites}".format(**state))
        print("Next coverage block:", "eligible for review" if state["next_block"] else "on hold")
    print("Recorded behavior checks, no tests rerun")
    print(f"Boot exports: {len(boot_checked)}/{len(exports)} = {len(boot_checked)/len(exports):.2%}")
    print("Total checked locations:", len(checked))
    for estimate in (15000, 25000, 40000):
        pct = (Decimal(100 * len(checked))/estimate).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        print(f"Research scenario ({estimate} units): {pct}%")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
