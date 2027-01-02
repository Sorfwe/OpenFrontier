# Block 01 call integration

Run after the local surveys in [progress.md](progress.md), with the same tools.
To exercise the additional kernel and virtual paths, first make private
[PCSX2 captures](pcsx2.md) in the menu and first level. Compatible captures
are detected locally. Without a matching handler or object table, some
chains remain unavailable. A different kernel can yield different counts.

~~~sh
python block_profiles.py
python block_link.py local/disc ZIG_PATH
python block_run.py local/disc
python block_status.py local/disc
python block_queue.py local/disc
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
The linker follows dependencies and emits ordinary direct C calls for
complete graphs supported by the current decoder. Mutual recursion requires
all outgoing edges to resolve. Both implementations still have to return
within their budgets and hit the recursive sites. The linked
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

807 of 1,945 callers (41.49%) and 1,403 of 4,067 direct sites (34.50%)
passed 206,592 comparisons. All 802 previous passes were retained.
The 1,138 remaining callers include 478 with missing dependencies,
324 incomplete reference runs, 75 without outcome variation, 254 without
full call coverage and 7 with trace differences. Block 02 remains closed.

The five additional callers passed at bases 0, 10725813, 11745281 and
12847177. The [input profiles](../results/block01-survey.json) can be
replayed after the standard build with the following commands.

~~~sh
python block_survey.py replay local/disc ZIG_PATH
python block_pixel_stops.py local/disc
~~~

The second command groups the first reference failures of the 38
experimental pixel callers in [this report](../results/pixel-stops.json).
Nine stopped inside the same boot routine. Seven encountered an invalid
address at the same REL instruction. Grouping identifies investigation
targets only. The four completed references still lacked call coverage.

To explore further, run python block_survey.py local/disc ZIG_PATH 3300 GROUP
once per group (0, 1, pixel). These jobs use separate scratch directories.
The time limit applies to each job in seconds. Counts depend on CPU speed.
The first profile with sufficient reference coverage and variation is
frozen per caller before comparison. Use collect on the original baseline
before promoting any results. It replaces the survey report. Always rerun
the full block after updating profiles.

### Previous checkpoint

All 802 also passed at bases 6341177, 2420135, 4000377, 5900039,
8567012, 1327609, 2397793, 4580489 and 7819329. Including the baseline
that gives 2,053,120 comparisons of the same 802 callers. The first five
bases were used in previous testing, including fixture debugging. The
remaining four provide fresh checks on this build.

The [work queue](../results/block01-summary.json) groups unresolved
callers by shared missing targets and unvisited sites. The private
local/links01/pending.csv provides one row per outstanding caller.
The ranking counts a target once per caller. It prioritizes cases where
there is just one currently known obstacle. Further dependencies can
appear when the first one is resolved. For partial cases, a site missing
from either 128-case batch is included. Example IDs are for investigation.
No projected caller count is added to coverage.

The first queue entry has a separate experiment. Run
python block_pixel.py local/disc ZIG_PATH --callers after the main build.
The helper at boot VA 0x1dfa120 reads a 29-entry table at 0x1e68fe0.
Its original 88 bytes and all 116 bytes of the loadable table are checked
by digest. A synthetic caller exercised every entry plus the default path
in 256 equal comparisons. The extension links 38 additional callers.
Of those, 25 hit an invalid address and nine failed the return check.
Four compared successfully on executed paths but did not hit all call
sites. They remain in the main queue. See the private report under
local/links01/pixel/callers for per-ID evidence.

For a private test run, use python block_fields.py local/disc 5 2 or
python block_mixed.py local/disc 5 2 to search for more representative
argument and field layouts with two workers for five minutes. These
commands replace earlier search results in their respective private
folders. Re-run the full sequence above to verify each candidate.
The search never supplies a return value for a missing callee.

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

## Earlier 694-caller checkpoint

This build passed all 694 credited callers at six extra bases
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

## Scope and limitations

The decoder checks local jump tables against SNR2 fixups and verifies their
entries against the captured RAM when testing a relocated image. Two optional
callback paths require backward propagation of a null argument from each
caller and dynamic checks at entry. The runner rejects unknown targets.
It tracks high register halves, selected packed instructions and separated
unaligned load/store pairs. The reference preserves the initial word at
first read even when later reads use another base register or width.
Unit 4111 at seed 6341300 exercises this condition.

The decoder supports bounded backward edges, paired doubleword
transfers and selected EE arithmetic. The memset specialization requires
an exact boot digest. The reference adapts its packed stores in Unicorn.
The SQRT operand convention follows the [PCSX2 FPU implementation](https://github.com/PCSX2/pcsx2/blob/master/pcsx2/FPU.cpp).
Exceptional FP flags and all platform services remain unverified.
Synthetic fixtures model sound owners, masks, handles and small tables.
They do not establish live game state. See [the capture guide](pcsx2.md).

The runtime.csv inventory tracks reachable indirect calls and system
services in unresolved graphs. The groups overlap. A detected service
does not imply that every execution path calls it. Blocking waits and
signals that can wake another thread require synchronization semantics.
Fixed return values would invalidate this test.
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
