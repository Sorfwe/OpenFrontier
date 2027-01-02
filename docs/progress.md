# Working game and research coverage

Working game acceptance: **0/10 (0.00%)**. This is a proposed checklist.
It counts demonstrated capabilities of a single native build, equally weighted,
without estimating labor. Record a build and reproduction evidence before
checking a box. A regression reopens the affected item.

- [ ] Reproducible native executable starts and reads locally supplied game data.
- [ ] Interactive main menu starts a new game.
- [ ] Playable opening level with camera, controls and collision.
- [ ] Combat, damage, death and restart work.
- [ ] Flight and vehicle missions work.
- [ ] Level transitions and mission progression work.
- [ ] Rendering, dialogue, music and effects work during play and cutscenes.
- [ ] Save and reload across restarts preserve progress and settings.
- [ ] All required levels and bosses are playable.
- [ ] Independent start-to-credits run on a clean installation without progression blockers.

100.00% requires all ten checks on the same build. Isolated emulation earns
no game acceptance credit. Exact binary matching is tracked separately.

## Recorded research

**2,971 checked candidates / 25,000 assumed units = 11.88%**.
The [pilot scenarios](experiment100.md) give 19.81% for 15,000 units and
7.43% for 40,000. Each location has equal weight. The denominator is uncertain,
selection favors short routines and tests cover limited inputs. This measures
research coverage. It does not estimate elapsed work, full equivalence,
progress toward a byte-identical rebuild or playable game readiness.

| Stage | Count | Scope |
| --- | ---: | --- |
| Earlier experiments | 9 | Four initial checks, three [memory card](memcard.md) and two reverb checks |
| Leaf survey | 325 | Compiled MIPS objects, one identical isolated body |
| Expanded leaf checks | 692 | Low-level C compiled to WebAssembly |
| Expanded caller checks | 1,945 | Low-level C with external calls mocked |
| Total | 2,971 | 267 of 1,063 exported boot text addresses (25.12%) plus unnamed and module code |

Excluding the mocked-call group leaves 1,026 candidates (4.10%).
Two early REL checks use a multiply adaptation. The new checks make
no new claims about MIPS binary equality.

## Integration checkpoint 01

Freeze the existing 2,971 units at the first threshold. Keep the previous
mocked-call survey for regression comparison. Integrating dependencies does
not increase the coverage numerator. Revisit coverage only after all 1,945
callers and 4,067 direct sites pass, with no remaining mock or unverified
dependency in their reachable chains. Review the results before moving on.
Repeat this sequence at 20%, 30% and subsequent ten-point thresholds.

The latest integrated run passed 807 of 1,945 callers and 1,403 of 4,067
direct sites. That leaves 1,138 callers. PCSX2 checks independently located
2,213 matching sites across 16 captures. These address checks do not show
that the game executed those calls. See [runtime replay](pcsx2.md).
[Integration method and next steps](links01.md).

## Expanded local experiment

Run after the leaf survey. Use Node 24, the same Python environment,
Zig 0.14.1, and a private disc extraction. Allow space for local traces.
Keep all files in local/wide private. No external model or service required.

~~~sh
python wide.py local/disc
python wide_c.py local/disc ZIG_PATH
python wide_trace.py local/disc 128
python wide_audit.py local/disc ZIG_PATH
python progress.py local/disc
python -m unittest -v
~~~

The scan finds 10,159 additional candidates. Boot exports, direct call
targets and relocated local pointers provide entry evidence. A pointer can
also name an internal block. Boundaries remain provisional. We reject
unanchored starts, loops and unsupported instructions in the recovery stage.
The generated C uses 32-bit local variables, expressions, labels, memory
helpers and explicit external calls. It is an intermediate representation
for research. No original names, types or complete ABI are inferred.

4,346 drafts compiled. For each complete trace the runner compares 128
cases per seed (0 and 811) with the MIPS64 5Kf model. It uses aligned
pointer-like inputs, patterned RAM and eight floating values. Real reads
are replayed in sequence, checking addresses, widths, writes and the low
32 bits of the integer and float result registers. Saved-register stack
traffic is omitted. Direct calls are replaced by hooks after the original
delay slots. They record the unrelocated destination and four integer and
four floating arguments, then supply controlled results without other
side effects. These tests do not establish correct linking, accurate
higher register bits, caller ABI or correct callees.

The audit recompiles the C, compares code sections and replays the
traces. An intentionally changed expected return must fail per accepted
candidate. 493 incomplete runs, 236 mismatches, 469 constant outcomes
and 511 with incomplete call coverage were excluded. Because backward
edges are excluded, observing the full call count on one path in each
seed exercises every direct call site. This does not cover all branches.
2,637 passed (675,072 comparisons, 261,712 original bytes). Distinctness
checks include raw bytes, masked relocation fields, C bodies and compiled
bodies. See local/wide/verified.csv for IDs, byte sizes, hashes and groups.
The addresses in this CSV are decimal. The previous CSV uses hexadecimal.
The counter reads both local reports and verifies original byte digests.

## Local leaf survey

Use the [local setup](reproduce.md) and run sequentially from the repo root.
Keep the generated files in the ignored local/survey directory. Do not
mix artifacts from different builds. Rebuild all steps after input changes.

~~~sh
python survey.py local/disc local/m2c/m2c.py ZIG_PATH
python survey_check.py local/disc 0
python survey_check.py local/disc 811
python survey_audit.py local/disc
python progress.py local/disc
~~~

Boot candidates start at exports or direct call targets. REL starts use
local JAL fixups. We require a single return with its delay slot and
exclude calls. These are inferred boundaries. We deduplicate raw bodies
and mask REL relocation fields for a second identity check. We run the
original unrelocated bytes, without loading the surrounding game.

Of 1,130 candidates, 883 produced objects passing the initial marker screen.
394 and 400 passed the respective runs. 326 passed both with at least two
distinct return/write outcomes in each run. One compiler warning excluded
a candidate. All 325 retained objects have distinct text digests and were
also rebuilt locally with warnings treated as errors. The 9,356 input bytes
include just one byte-identical rebuild (BIN/1001.REL + 0x749e0, 12 bytes).
This is an isolated match before linking.

Each pair has 256 comparisons (83,200 total) in Unicorn MIPS64 5Kf.
Inputs include scalar boundary values, pseudorandom words, separate pointer
buffers and synthetic indirect fields. Compare inferred integer return bits,
read addresses and widths, and stores including values. Order of disjoint
stores and order of reads are ignored. A changed destination alone can vary
the outcome. Signatures come from m2c. These tests can miss omitted outputs,
aliasing, untested branches, relocation effects and platform differences.
They are differential smoke tests, not a proof of semantic equivalence.

The audit writes local/survey/verified.csv. The progress counter verifies
input hashes and reads this file. Without either survey report only the nine earlier checks
are counted. The original 100-row experiment is unchanged.

## Reverb parameter checks

Run python check_reverb.py local/disc local/m2c/m2c.py ZIG_PATH with the
same tool versions as the memory card checks. Uses local/parallel/104-105.

| SCUS_975.58 export | Boot VA | Input / object bytes | Cases passed |
| --- | --- | --- | --- |
| LLSOUND_GetReverbParams | 0x1DF13C8 | 52 / 56 | 4,096 |
| LLSOUND_SetReverbParams | 0x1DF1400 | 36 / 40 | 4,096 |

Both original and rebuilt bodies returned with the expected four 32-bit
writes across eight values per argument, including high-bit patterns.
We compared destinations, widths and values without considering write order.
Each body runs from its export through the return delay slot with no
relocation or instruction rewriting. Neither object matches byte for byte.
Distinct output pointers only. This does not test audio output, valid
parameter ranges or the meaning of individual fields.

Codex assisted with selection, testing, tooling and documentation.
