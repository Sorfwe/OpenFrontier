"""Summarize relocated tests by caller, keeping contradictory results visible."""
from collections import Counter,defaultdict
from pathlib import Path
import json
from block_graph import LINK
from block_proof import verify,fingerprint
from pcsx2_capture import PRIVATE


def nan_pair(detail):
    if not isinstance(detail,dict) or 'at' not in detail:return False
    i=min(6,detail['at'])
    return all(len(detail.get(key,[]))>i and
               0x7f800000<(detail[key][i]&0x7fffffff)<=0x7fffffff
               for key in ('expected','got'))


def summarize(reports):
    by_id=defaultdict(set)
    reads=set()
    other=set()
    counts=Counter()
    for report in reports:
        counts.update(report['results'].values())
        for idx,status in report['results'].items():
            by_id[idx].add(status)
            if status=='pass' and report['initial_words'][idx]>0:reads.add(idx)
            if status=='mismatch' and not nan_pair(report['failures'].get(idx)):other.add(idx)
    passes={i for i,s in by_id.items() if 'pass' in s}
    failures={i for i,s in by_id.items() if 'mismatch' in s or 'trap' in s}
    return dict(runs=len(reports),observations=dict(counts),unique_callers=len(by_id),
                any_pass=len(passes),any_ram_pass=len(reads),any_difference=len(failures),
                mixed=sorted(passes&failures),ram_pass_without_difference=len(reads-failures),
                other_mismatch=sorted(other),differences=sorted(failures))


def main():
    verify(LINK)
    signature=fingerprint(LINK/'verification.json')
    known={fingerprint(p) for p in (LINK/'relocated').glob('*/linked.wasm')}
    groups={}
    for name in ('compare','objects'):
        reports=[]
        for path in PRIVATE.glob('*/'+name+'/relocated/report.json'):
            row=json.loads(path.read_text())
            if row.get('verification')!=signature:continue
            if row['digest']!=path.parents[2].name or row['binary'] not in known:
                raise ValueError('invalid provenance')
            reports.append(row)
        groups[name]=reports
    combined=sum(groups.values(),[])
    if not combined:raise ValueError('run pcsx2_compare.py with --relocated first')
    groups['combined']=combined
    data={k:summarize(v) for k,v in groups.items()}
    data['states']=len({r['digest'] for r in combined})
    data['verification']=signature
    (PRIVATE/'comparison.json').write_text(json.dumps(data,indent=2))
    print(json.dumps(data['combined']))

if __name__=='__main__':main()
