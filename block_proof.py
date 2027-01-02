"""Detect stale compiler, runner, fixtures or results in a private verification run."""
from pathlib import Path
import hashlib,json

SOURCE=Path(__file__).resolve().parent
SOURCES=('wide_c.py','block_graph.py','block_link.py','block_run.py','block_helpers.py',
         'block_seek.py','block_strings.py','block_switch.py','block_optional.py','block_cache.py',
         'block_services.py','block_close.py','block_virtual.py','pcsx2_reloc.py','block_verify.js','wide_trace.py')
ARTIFACTS=('linked.c','linked.wasm','sites.csv','modes.json','chains.csv','failures.json','diagnostics.json')


def fingerprint(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def inventory(folder):
    data={name:fingerprint(SOURCE/name) for name in SOURCES}
    for name in ARTIFACTS:
        path=folder/name
        data[name]=None if name=='modes.json' and not path.exists() else fingerprint(path)
    return data


def commit(folder):
    tmp=folder/'verification.tmp'
    tmp.write_text(json.dumps(inventory(folder),indent=2))
    tmp.replace(folder/'verification.json')


def verify(folder):
    expected=json.loads((folder/'verification.json').read_text())
    current=inventory(folder)
    if expected!=current:
        changed=[key for key in current if current[key]!=expected.get(key)]
        raise ValueError('stale test results: '+str(changed))
