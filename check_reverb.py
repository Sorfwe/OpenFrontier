"""Isolated boot reverb checks. See docs/progress.md."""
from itertools import product
from struct import pack

EXPORTS = (
    ("LLSOUND_GetReverbParams__FP10ReverbTypePiN21", 0x1DF13C8, 52),
    ("LLSOUND_SetReverbParams__F10ReverbTypeiii", 0x1DF1400, 36),
)
FIELDS = tuple(0x1F8C850 + 8*i for i in range(4))
OUTPUTS = (0x200030, 0x200014, 0x200004, 0x200020)
VALUES = (0, 1, 2, 0x7fffffff, 0x80000000, 0xffffffff, 0x12345678, 0x89abcdef)


def vectors(name):
    if name not in {item[0] for item in EXPORTS}:
        raise ValueError(name)
    getter = name == EXPORTS[0][0]
    for words in product(VALUES, repeat=4):
        dest = OUTPUTS if getter else FIELDS
        memory = [(p, pack("<I", v ^ 0xffffffff)) for p, v in zip(dest, words)]
        if getter:
            memory.extend((p, pack("<I", v)) for p, v in zip(FIELDS, words))
        writes = sorted((p, 4, v) for p, v in zip(dest, words))
        yield OUTPUTS if getter else words, memory, None, writes


if __name__ == "__main__":
    from check_memcard import run_exports
    run_exports(EXPORTS, 104, vectors)
