"""Compare name/length evidence and exact SAC body digests. No game bytes emitted."""
import argparse
import bisect
import hashlib
import json
import re
import struct
from collections import defaultdict, Counter
from pathlib import Path

from pilot import boot
from references import rows, LOCK


def research(work, disc):
    names, start, text = boot(disc / 'SCUS_975.58')
    labels = {n: a-start for n, a in names.items() if start <= a < start+len(text)}
    pins = json.loads(LOCK.read_text())
    sm, sac = 'rac5-sm-decomp', 'rac-sac-decomp'

    def read(repo, key):
        return rows(work / repo, pins[repo], key+'.tsv')

    sizes = {sm: defaultdict(set), sac: defaultdict(set)}
    for row in read(sm, 'boot/witness_boundaries'):
        sizes[sm][row['symbol']].add(int(row['body_bytes']))
    for row in read(sm, 'levels/function_names'):
        sizes[sm][row['symbol']].add(int(row['size']))
    rosters = {sm: {r['symbol'] for r in read(sm, 'boot/symbols') if r['section']=='.text'}, sac:set()}
    rosters[sm].update(sizes[sm])
    sources = defaultdict(set)
    for zone in ('boot', 'levels'):
        for row in read(sac, zone+'/units'):
            if row['kind'] == 'function':
                sizes[sac][row['name']].add(int(row['size']))
                rosters[sac].add(row['name'])
        lengths = defaultdict(set)
        for row in read(sac, zone+'/bodies'):
            lengths[row['source']].add(int(row['size']))
        for row in read(sac, zone+'/body_sources'):
            digest = row['body_sha256']
            if len(digest) == 64 and len(lengths[row['source']]) == 1:
                size, = lengths[row['source']]
                sources[size, digest].add(row['source'])
    stats = Counter()
    ends_by_name = {}
    found = defaultdict(list)
    bounded = defaultdict(Counter)

    def scan(module, data, lo, hi, base):
        # Starts from direct jal and named text locations. Return end includes delay slot.
        calls = {((word & 0x3ffffff)*4)-base for word, in struct.iter_unpack('<I', memoryview(data)[lo:hi])
                 if word >> 26 == 3}
        targets = sorted(x for x in calls | (set(labels.values()) if not lo else set()) if lo <= x < hi)
        ends = [m.start()+8 for m in re.compile(b'\x08\x00\xe0\x03').finditer(data, lo, hi-4)
                if m.start()%4 == 0]
        for i, x in enumerate(targets):
            ceiling = targets[i+1] if i+1 < len(targets) else hi
            j = bisect.bisect_left(ends, x+8)
            if j == len(ends) or ends[j] > ceiling:
                continue
            y = ends[j]
            if not lo and ceiling-y in (0,4) and not any(data[y:ceiling]):
                ends_by_name[x] = y-x
            region = data[x:y]
            key = (len(region), hashlib.sha256(region).hexdigest())
            stats['tested'] += 1
            if ceiling-y in (0,4) and not any(data[y:ceiling]) and len(region)>=32:
                # An internal shape test only. Drop direct jump targets, retain all other bits.
                shape = bytearray(region)
                for k in range(3,len(shape),4):
                    if shape[k] >> 2 in (2,3):
                        shape[k-3:k+1] = bytes((0,0,0,shape[k] & 252))
                bounded[hashlib.sha256(shape).digest()][key] += 1
            if key in sources:
                found[key].append((module, hex(x+base), ceiling-y in (0,4) and not any(data[y:ceiling])))

    scan('SCUS_975.58', text, 0, len(text), start)
    for path in sorted((disc/'BIN').glob('*.REL')):
        data = path.read_bytes()
        h = struct.unpack_from('<15I', data)
        top = max(o for o,info,_ in struct.iter_unpack('<IIi', data[h[1]:h[3]]) if info & 255 == 4)+8
        if data[:4] != b'SNR2' or not 256 <= top <= h[1]:
            raise ValueError(path)
        scan(path.name, data, 256, top, 0)
    matches = {}
    for repo in pins:
        overlap = sorted(labels.keys() & rosters[repo])
        aligned = [n for n in overlap if ends_by_name.get(labels[n]) in sizes[repo][n]]
        stats[repo+'_symbols'] = len(overlap)
        stats[repo+'_size_candidates'] = len(aligned)
        matches[repo] = dict(names=overlap, length_candidates=aligned)
    stats['named_union'] = len(labels.keys() & set.union(*rosters.values()))
    stats['length_union'] = len(set.union(*(set(row['length_candidates']) for row in matches.values())))
    stats['bounded_32_placements'] = sum(sum(group.values()) for group in bounded.values())
    stats['bounded_32_patterns'] = sum(len(group) for group in bounded.values())
    stats['bounded_32_shapes'] = len(bounded)
    stats['similar_only'] = sum(sum(count for key,count in group.items() if key not in found)
                                for group in bounded.values() if group.keys() & found.keys())
    stats['sac_digests'] = len(sources)
    evidence = []
    for (size, digest), places in sorted(found.items(), reverse=True):
        support = sum(p[2] for p in places)
        stats['equal_placements'] += len(places)
        stats['equal_patterns'] += 1
        if size >= 32 and support:
            stats['supported_32_patterns'] += 1
            stats['supported_32_bytes'] += size
            stats['supported_32_placements'] += support
            if len(sources[size,digest]) == 1:
                stats['single_source_supported_32'] += 1
        evidence.append(dict(length=size, sha256=digest, sac=sorted(sources[size,digest]), count=len(places),
                             modules=len(set(p[0] for p in places if p[2])),
                             bounded=support, example=next((p for p in places if p[2]),places[0])))
    return dict(counts=stats, symbol_matches=matches, evidence=evidence)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('work', type=Path)
    cli.add_argument('disc', type=Path)
    args = cli.parse_args()
    report = research(args.work, args.disc)
    print(json.dumps(report['counts'], indent=2))
    out = Path(__file__).resolve().parent / 'local' / 'reuse.json'
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(report,indent=2)+'\n', encoding='utf8')
