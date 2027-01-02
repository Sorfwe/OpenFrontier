"""Group pixel caller stops without changing execution or granting coverage."""
from collections import defaultdict
import gc
import json
from pathlib import Path
import sys
from block_pixel import expanded
from block_run import BASE, STRIDE, LINK, UC_MIPS_REG_PC, prepare
from block_proof import verify
from block_campaign import save


def location(exc, arena):
    # Only inspect the two known failure sites in the reference runner.
    frame = exc.__traceback__
    while frame.tb_next:
        frame = frame.tb_next
    state = frame.tb_frame.f_locals
    if str(exc) == 'invalid address':
        pc = state['pc']
    elif str(exc) == 'return':
        pc = state['vm'].reg_read(UC_MIPS_REG_PC)
    else:
        raise exc
    index, offset = divmod(pc - BASE, STRIDE)
    key, size = arena[index]
    if offset >= size or offset % 4:
        raise ValueError('outside generated function')
    return key, offset


def survey(root):
    verify(LINK)
    roots, nodes, graph, _, _, keys = expanded(root)
    arena = {n[0]: (k, len(n[1])) for k, n in nodes.items()}
    modes = json.loads((LINK / 'modes.json').read_text())
    stops = defaultdict(list)
    completed = []
    for k in sorted(keys):
        unit = roots[k]['id']
        try:
            prepare(k, nodes, graph, unit=unit, mode=modes.get(unit, 0))
        except ValueError as exc:
            (module, start), offset = location(exc, arena)
            site = hex(start + offset) if str(exc) == 'invalid address' else 'multiple PCs possible'
            stops[str(exc), module, hex(start), site].append(unit)
        else:
            completed.append(unit)
        gc.collect()
    verify(LINK)
    groups = [dict(reason=r, module=m, function=f, site=s, callers=sorted(ids))
              for (r, m, f, s), ids in sorted(stops.items(), key=lambda item: -len(item[1]))]
    save(Path('results'), 'pixel-stops.json',
         dict(groups=groups, reference_completed=sorted(completed)))
    print(len(keys), len(groups), len(completed))


if __name__ == '__main__':
    survey(Path(sys.argv[1]))
