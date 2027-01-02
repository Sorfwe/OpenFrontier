"""Time-bounded reference-only fixture discovery with independent trace checks."""
import csv, gc, json, time
from pathlib import Path
from block_campaign import attempt, check, save
from block_graph import LINK, resolve
from block_proof import fingerprint, verify
from block_search import varied
from block_pixel import expanded
from pcsx2_reloc import compile_image


def profile(phase, unit):
    # Mix register masks and structure fields independently of C output.
    x = (phase * 2654435761 + int(unit) * 2246822519) & 0xffffffff
    x ^= x >> 16
    mask = (1, 2, 4, 8, 16, 32, 64, 128, 6, 14, 30, 62, 126, 254, 12, 28)[phase % 16]
    reg = mask | (((x >> 17) % 8) << 8)
    field = (x & 65504) | (31, 24, 16, 8)[x % 4]
    if phase % 5 == 0:
        return 0x100000 | reg
    if phase % 5 == 1:
        return 0x200000 | field | ((x >> 4) & 0xf0000)
    return 0x40000000 | (reg << 16) | field


def run(root, zig, seconds, group):
    deadline = time.monotonic() + seconds
    verify(LINK)
    stamp = fingerprint(LINK / 'verification.json')
    pixel = group == 'pixel'
    bundle = expanded(root) if pixel else resolve(root)
    binary = compile_image(bundle, zig) if pixel else LINK / 'linked.wasm'
    digest = fingerprint(binary)
    dest = LINK / ('survey-' + group)
    dest.mkdir(exist_ok=True)
    with (LINK / 'block01.csv').open() as stream:
        pending = {r['id'] for r in csv.DictReader(stream)
                   if r['status'] in ('reference', 'partial', 'constant')}
    keys = {r['id']: k for k, r in bundle[0].items() if k in bundle[-1]
            and (pixel or (r['id'] in pending and int(r['id']) % 2 == int(group)))}
    if not keys:
        raise ValueError('empty queue')
    outcomes = {}
    tested = 0
    bases = BASES
    for phase in range(100000):
        for unit, key in sorted(keys.items()):
            if time.monotonic() >= deadline:
                break
            if unit in outcomes:
                continue
            mode = profile(phase, unit)
            tested += 1
            if tested % 24 == 0:
                gc.collect()
            if not attempt(bundle, key, mode, 0, True):
                continue
            row = attempt(bundle, key, mode, 0)
            if not row or not varied(row[1:4]):
                continue
            # Freeze on first eligible profile even when a comparison fails.
            results = []
            for base in bases:
                if base:
                    row = attempt(bundle, key, mode, base)
                results.append(check([row], dest, binary)[unit] if row else 'reference')
                if results[-1] != 'pass':
                    break
            outcomes[unit] = [mode, results]
            print(unit, mode, results, flush=True)
        save(dest, 'survey.json', dict(baseline=stamp, binary=digest, bases=bases,
             size=len(keys), probes=tested, phases_started=phase+1, outcomes=outcomes))
        if time.monotonic() >= deadline or len(keys) == len(outcomes):
            break
    verify(LINK)
    if fingerprint(binary) != digest or fingerprint(LINK / 'verification.json') != stamp:
        raise ValueError('changed baseline')
    print('verified', group, len(keys), tested, len(outcomes), flush=True)


BASES = (0, 10725813, 11745281, 12847177)

def replay(root, zig, report):
    """Rebuild the relevant graph and verify the published profiles only."""
    data = json.loads(report.read_text())
    verify(LINK)
    if not data['profiles']:
        raise ValueError('empty report')
    if data['bases'] != list(BASES):
        raise ValueError('unexpected survey inputs')
    for pixel in (False, True):
        items = {i: v for i, v in data['profiles'].items() if v['pixel'] == pixel}
        if not items:
            continue
        bundle = expanded(root) if pixel else resolve(root)
        binary = compile_image(bundle, zig) if pixel else LINK / 'linked.wasm'
        dest = LINK / 'survey-replay'
        dest.mkdir(exist_ok=True)
        keys = {r['id']: k for k, r in bundle[0].items() if k in bundle[-1]}
        for unit, item in items.items():
            for base in BASES:
                row = attempt(bundle, keys[unit], item['mode'], base)
                if not row or check([row], dest, binary) != {unit: 'pass'}:
                    raise ValueError((unit, base))
            print('verified', unit, flush=True)
    verify(LINK)


def collect(report):
    verify(LINK)
    stamp = fingerprint(LINK / 'verification.json')
    with (LINK / 'block01.csv').open() as stream:
        queue = {r['id']: r for r in csv.DictReader(stream)}
    profiles = {}
    counts = {}
    for group in ('0', '1', 'pixel'):
        data = json.loads((LINK / ('survey-' + group) / 'survey.json').read_text())
        if data['baseline'] != stamp or data['bases'] != list(BASES):
            raise ValueError('different baseline or seeds')
        counts[group] = dict(probes=data['probes'], callers=data['size'], rejected=0)
        for unit, (mode, results) in data['outcomes'].items():
            if results != ['pass'] * len(BASES):
                counts[group]['rejected'] += 1
                continue
            if unit in profiles or queue[unit]['status'] in ('pass', 'mismatch'):
                raise ValueError(unit)
            profiles[unit] = dict(mode=mode, pixel=group == 'pixel',
                                  previous=queue[unit]['status'], sites=int(queue[unit]['calls']))
    if not profiles:
        raise ValueError('no eligible profiles, keeping previous report')
    save(report.parent, report.name, dict(profiles=profiles, counts=counts, bases=BASES))
    print(len(profiles), sum(v['sites'] for v in profiles.values()), counts)

if __name__ == '__main__':
    import sys
    report = Path('results/block01-survey.json')
    if sys.argv[1] == 'collect':
        collect(report)
    elif sys.argv[1] == 'replay':
        replay(Path(sys.argv[2]), Path(sys.argv[3]), report)
    else:
        run(Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
