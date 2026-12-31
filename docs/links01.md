# Block 01 call integration

Run after the local surveys in [progress.md](progress.md), with the same tools.

~~~sh
python block_profiles.py
python block_link.py local/disc ZIG_PATH
python block_run.py local/disc
python block_status.py local/disc
python -m unittest -v
python progress.py local/disc
~~~

Use the commands in order. A failed command invalidates downstream reports.
Everything under local/links01 stays private. The status reader checks cohort
identity, regenerated C and the partitions in the last report. It does not
execute the chains again.

The frozen callers contain 4,067 direct calls to 2,225 module/address pairs.
We resolve imports through named boot exports and check local targets against
packed JAL fixups. A resolved address alone earns no integration credit.
The linker recursively follows dependencies and emits ordinary direct C calls
only for complete acyclic graphs supported by the current decoder. The linked
Wasm module imports only RAM access, tracing and result reporting. It accepts
no external return values. Its data starts from a deterministic synthetic
pattern and stores are visible across calls.

The reference runner remaps JAL targets into an isolated code arena, preserves
delay slots and executes the original bodies in Unicorn. For EE multiply it
copies the low product into the destination register. Both runners start from
the same seeded inputs but compute their own memory effects. We compare
ordered access events, call sites and two low result words. Stack save/restore
traffic for preserved registers is excluded. Each transitively reachable call
site must execute in both sets of 128 cases. Both sets must show variation in
stores or final outputs. A successful caller counts only its own direct sites.

## Current offline run

694 of 1,945 callers (35.68%) and 1,188 of 4,067 direct sites (29.21%)
passed 177,664 comparisons. All 690 passes from the preceding checkpoint
were retained. The 1,251 remaining callers include 793 with missing
dependencies, 199 incomplete reference runs, 84 without outcome variation,
164 without full call coverage and 11 with trace differences.
The next coverage block remains closed.

The small block01-profiles.json file contains only numeric test generator
settings. On a fresh checkout, block_profiles.py imports them into local/
and applies the explicit per-caller fixtures in block_run.py at execution.
Local discovery files take priority. Changing inputs requires a full rerun.
The verification inventory covers generator sources, compiled output,
input choices and results. The status command rejects stale evidence.

To test additional inputs without searching for new settings, run
python block_holdout.py local/disc 1048811 1172231. Each base starts
two batches of 128. Reports are stored under local/links01/holdout with
the verification digest. Review uncovered branches, constant effects and
reference errors separately from genuine trace mismatches. No holdout
or PCSX2 diagnostic grants credit.

The final build passed all 694 credited callers at six extra bases
(1048811, 1172231, 1292437, 1435553, 1684321 and 1966321).
That adds 1,065,984 comparisons to the baseline 177,664. The total
of 1,243,648 covers repeated tests of the same 694 functions. These
bases were used during fixture debugging, so the final rerun is a
regression test. In particular the output table for units 2878 and 2879
must stay outside the synthetic owner range. Seed 1049703 previously
made the owner overlap the table. Unit 4959 now varies both an activity
flag and a speed threshold in each batch.

A seventh, previously unused base (2381947) passed all 694 callers after
those fixes. The baseline, six regressions and fresh run together give
1,421,312 successful comparisons on the credited callers.

The new decoder supports bounded backward edges, paired doubleword
transfers and selected EE arithmetic. The memset specialization requires
an exact boot digest. The reference adapts its packed stores in Unicorn.
The SQRT operand convention follows the [PCSX2 FPU implementation](https://github.com/PCSX2/pcsx2/blob/master/pcsx2/FPU.cpp).
Exceptional FP flags and all platform services remain unverified.
Synthetic fixtures model sound owners, masks, handles and small tables.
They do not establish live game state. See [the capture guide](pcsx2.md).

The runtime.csv inventory identifies 614 affected callers, including 507
with indirect dispatch and 163 with system services. These groups overlap.
FlushCache affects 97 callers. Blocking and signaling semaphores require
real synchronization semantics. Fixed return values would invalidate this test.
Missing dependencies can conceal further edges. The current variation
criterion also rejects intrinsically constant effects at fixed addresses.
For example, ID 2394 always writes the same word and returns zero.
Do not label constant cases as passed without separate evidence.
Use the latest block01.csv and dependencies.csv to plan work.

## Historical first run

| Classification | Callers |
| --- | ---: |
| Passed without call substitutes | 277 |
| Dependency still unavailable | 1,383 |
| Incomplete MIPS run or invalid synthetic address | 88 |
| Different traces | 35 |
| Incomplete call coverage | 54 |
| No variation in effects | 108 |

The 277 passes represent 70,912 comparisons and 416 direct sites targeting
233 distinct destinations. The remaining 1,668 callers stay in the queue.
These are limited tests. Synthetic memory is not a loaded game state, local
data relocations are incomplete, full register/ABI equivalence is unproven,
and some inferred boundaries may be wrong. Compiled entries that fail testing
remain available for diagnosis only.

For this historical run, the starting point was dependencies.csv, sorted by affected caller count. The first
priority is the sound loop at SCUS_975.58 0x1df2a70, reachable from 183
roots. Then check memset at 0x1e2c214. Counts overlap and clearing one
dependency may still leave others. Use sites.csv for the direct map,
block01.csv for dispositions and status.json for the next-block decision.
Keep new coverage work on hold while the decision is false.
