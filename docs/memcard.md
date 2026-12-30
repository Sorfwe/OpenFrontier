# Memory card state and Hero Mode

Three hand-picked boot exports outside the original 100-candidate sample.
All three m2c drafts compiled unedited with the benchmark wrapper. The original
and recompiled routines passed the same 66,850 cases in Unicorn. None matched
byte for byte.

| SCUS_975.58 export | Boot VA | Original / compiled bytes | Cases |
| --- | --- | --- | --- |
| MEMCARD_Idle__Fv | 0x1DE8120 | 28 / 32 | 65,536 |
| MEMCARD_Busy__Fv | 0x1DE8140 | 16 / 20 | 34 |
| MEMCARD_SetHeroMode__FUi | 0x1DE8198 | 36 / 36 | 1,280 |

Idle reads the second and fourth bytes of a little-endian status word.
We covered every pair, setting the other two bytes to their complements.
Busy reads a separate word. We tested zero, all ones and each single bit.
These predicates should not be assumed to be opposites.

Hero Mode changed only bit 2 of the settings byte, preserving the other
seven bits across all 256 starting values and arguments 0, 1, 2, 0x80000000
and 0xffffffff. Zero cleared the bit. All four nonzero inputs set it.
This checks a memory update, not persistence to a physical card.

## Reproduce locally

Follow [the setup guide](reproduce.md) for the extracted US disc, Python
dependencies, pinned m2c revision and Zig 0.14.1. From the repository root run

~~~sh
python check_memcard.py local/disc local/m2c/m2c.py ZIG_PATH
~~~

Tested with Python 3.13.2 and Unicorn 2.1.4. Local outputs go to
local/parallel/101 through 103. The runner takes each exported entry through
its first return and delay slot, excluding any trailing bytes before the next
export. No relocation or instruction rewriting was applied. We selected
Unicorn's MIPS64 5Kc for both sides after the default CPU raised an exception
on the original Hero Mode routine, which uses MOVZ.

Each case compares memory writes and, for the two predicates, the low 32
return bits against explicit expectations. These are isolated synthetic states
on a generic CPU model. They do not establish full PS2 equivalence.

Independent check requested: can someone reproduce the Hero Mode write on
an R5900 emulator and confirm that the widescreen bit survives both transitions?
Please share counts and tool versions only. Keep game data and generated code local.

Codex assisted with candidate selection, tooling, execution and documentation.
