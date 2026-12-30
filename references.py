"""Create a deterministic, metadata-only comparison from two pinned Git objects."""
import argparse
import csv
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOCK = ROOT / "sources.json"


def rows(repo, commit, filename):
    data = subprocess.check_output(["git", "-C", str(repo), "show", commit + ":config/" + filename])
    return list(csv.DictReader((s for s in data.decode().splitlines() if not s.startswith("#")),
                               delimiter="\t"))


def build(base):
    pins = json.loads(LOCK.read_text())
    inventories, names = {}, {}
    for repo, commit in pins.items():
        folder = base / repo
        modules = rows(folder, commit, "levels/modules.tsv")
        files = (["boot/symbols.tsv", "levels/function_names.tsv"] if repo == "rac5-sm-decomp"
                 else ["boot/units.tsv", "levels/units.tsv"])
        pool = {r.get("symbol", r.get("name")) for file in files for r in rows(folder, commit, file)}
        names[repo] = {s for s in pool if s and not s.startswith(("func_", "sub_"))}
        inventories[repo] = dict(revision=commit, catalogs=files, names=len(names[repo]),
                                 modules=[r["path"] for r in modules],
                                 export_range=[min(int(r["exports"]) for r in modules),
                                               max(int(r["exports"]) for r in modules)])
    common = sorted(set.intersection(*names.values()))
    return dict(references=inventories, shared_count=len(common), shared=common)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("parent", type=Path, help="Parent of both OpenRAC Git clones")
    cli.add_argument("--check", action="store_true")
    args = cli.parse_args()
    output = ROOT / "baseline.json"
    result = build(args.parent)
    if args.check:
        if json.loads(output.read_text(encoding="utf8")) != result:
            raise SystemExit("baseline mismatch")
    else:
        output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    print("Shared names:", result["shared_count"])
