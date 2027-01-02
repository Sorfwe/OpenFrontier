# Local PCSX2 memory checks

Install the optional dependencies from requirements-pcsx2.txt. The Windows
launcher names below refer to local shortcuts. From the checkout, their
equivalents are python pcsx2_local.py ../../work with no option to start,
--live to capture, --monitor to watch, or python pcsx2_compare.py
../../work/tlf --live --relocated to compare. Supply your own workspace
directory in place of ../../work. Keep private data outside Git.

The workspace uses a separate [PCSX2 v2.8.2 portable archive](https://github.com/PCSX2/pcsx2/releases/tag/v2.8.2)
under work/pcsx2/app. No network service is enabled. Use a
[BIOS dumped from your own console](https://pcsx2.net/docs/setup/bios/).
Place it in work/pcsx2/app/bios and run outputs/Start-OpenFrontier.cmd.
Finish the first-run wizard and select the BIOS if prompted. Leave the
console window open during play. It checks the portable sstates folder
every two seconds. Stop the watcher by closing that console window.

Press F1 to save a state, then F2 before the next snapshot to preserve
the previous slot. Useful captures include the main menu, a loaded level,
and the same level just before and after a sound or interaction. Wait for
the Captured line before exiting. To import an existing state, drag the
.p2s file onto the launcher. Running with --scan rechecks the state folder.
Use --watch to monitor an already running portable instance without starting
a second one. Use only one watcher at a time.
Use --check to verify portable configuration without launching the game.

The importer reads only eeMemory.bin and checks the archive member size,
CRC and boot text. It supports stored, Deflate and Zstandard ZIP entries
with Python 3.13 and zstandard 0.25.0. The directory watcher filters
SCUS-97558 (09651B23). It expects standard 32 MiB EE memory.
See [PCSX2 state layout](https://github.com/PCSX2/pcsx2/blob/v2.8.2/pcsx2/SaveState.cpp)
and [ELF CRC](https://github.com/PCSX2/pcsx2/blob/v2.8.2/pcsx2/Elfheader.cpp).

Each distinct state creates local/captures/<digest>/ee.bin and report.json.
Keep these files private. Reports include boot checks, candidate module bases,
read and seek callbacks from the file descriptor table and mapped direct
call comparisons against local/links01/sites.csv. Static pointer candidates
may be stale. An address is not proof a call ran. Overlapping candidates
or missing modules are left unresolved. Snapshots alone cannot verify the
behavior of OS services. No captured pointer is executed by this tool.

After import, local/captures/summary.json combines all cached snapshots
for this serial and ELF CRC using the current links01 inventory. The key
is the source module and call offset. A mismatch in any snapshot removes
that site from the matching count. Missing endpoints supply no evidence.
Keep the summary private too. Run python -m unittest -v for offline tests.

Two PCSX2 2.8.2 intro snapshots (SCUS-97558, CRC 09651B23) each matched
87 of 87 boot probes and 367 of 367 mapped direct calls. Both had the
same FRONTEND candidate. Neither exposed active file descriptors.

## Direct capture and replay

Install the optional dependencies in requirements-pcsx2.txt. With one
running portable instance on Windows x64, use the following shortcuts.

| Action | Launcher option | Standalone command from the repository |
| --- | --- | --- |
| Capture once | --live | python pcsx2_live.py ../../work |
| Capture on transitions | --monitor | python pcsx2_live.py ../../work --seconds 180 --limit 12 |
| Check captured disc callbacks | | python pcsx2_disk.py |
| Verify cached sectors against the private ISO | | python pcsx2_disk.py --iso ../../work/tlf.iso |
| Compare using a captured image | | python pcsx2_compare.py ../../work/tlf DIGEST_PREFIX |
| Also use candidate object pointers from RAM | | python pcsx2_compare.py ../../work/tlf --objects DIGEST_PREFIX |

The reader checks the exact executable path, locates its EEmem export,
reads guest RAM without writing to the emulator and verifies the boot code.
It needs no PINE service. Sampling while running can span multiple frames.
Use a paused capture or a save state for a stable scene. The monitor samples
the descriptor table and a FRONTEND code window every 20 ms when idle.
It can miss brief changes. Queue depth is bounded. The module detector
requires a matching relocated SNR2 header and at least 75% code probes.

The local input generator follows PCSX2 2.8.2
[recording layout](https://github.com/PCSX2/pcsx2/blob/v2.8.2/pcsx2/Recording/InputRecordingFile.cpp)
and [controller mapping](https://github.com/PCSX2/pcsx2/blob/v2.8.2/pcsx2/Recording/PadData.cpp).
For example, run `python pcsx2_replay.py MENU_STATE.p2s demo idle=12 cross=14 idle=240`.
Open the generated .p2m2 through Tools → Input Recording → Play. Press
Space to resume and stop the replay at its end. Keep the accompanying
_SaveState.p2s in place. Never replay a menu script on a different state
or memory card configuration without first checking the selected options.

The local test run used slot 3 at New Game and slot 4 in the first level.
The transition loaded 101.REL and replaced FRONTEND.REL with 1001.REL.
Five captures showed an active file at slot zero. The seek callback at
0x01e25f30 and read callback at 0x01e25d38 matched the original boot code.
The disc test copies each image to an isolated MIPS emulator, narrows
stack-only register spills to 64 bits and stops before physical sector I/O.
The comparison runner initializes accessed words from a snapshot but uses
generated arguments and relocated test code. Its results are supplemental.
Live RAM, reports, recordings and save states belong under local/ only.

## Rechecking a scene

Pause at the scene of interest. Run Compare-OpenFrontier.cmd from outputs
or use Compare-OpenFrontier.cmd --units 2188,2227,2358 for a short run.
Use --objects to seed the first arguments from possible object addresses.
For reproducible comparisons against saved captures, use the commands below
with the workspace layout described above. Replace PREFIX with the first
six or more lowercase hex digits printed during capture.

~~~sh
python pcsx2_compare.py ../../work/tlf --relocated PREFIX
python pcsx2_compare.py ../../work/tlf --relocated --objects PREFIX
python pcsx2_report.py
python pcsx2_dispatch.py ../../work
~~~

Relocation checks the loaded instructions against the disc image, permitting
known call destinations and supported immediate changes at packed fixups.
For a high half it permits either carry consistent with the module base.
It reads the actual high half from the capture. The linked build for that
layout is private and cached by source digest. A comparison still runs the
two implementations in isolation with generated arguments. It cannot tell
which arguments the game originally used. Runs without --relocated are
diagnostics using disc addresses and can read unrelated data.

The summary includes only full relocated reports for the current verification
digest. It counts each caller once across scenes, lists mixed outcomes and
retains floating-point bit differences. Filtered checks go to selected/
and never overwrite the full comparison. A scene with no candidate objects
is skipped in object mode.

The recorded run covered 16 images and 7 additional object-pool runs.
Of 469 callers attempted, 145 passed in at least one replay and 98
passed with actual snapshot reads. Of those 98, 89 showed no mismatch
in any tested scene. Eighteen callers had a mismatch somewhere, including
nine with a pass in another run. In each mismatch the first differing
word on both sides had a NaN bit pattern. The runner preserves the
difference. These tests cannot establish actual hardware floating-point
behavior. In the first-level layout, 467 eligible chains used 1,241 verified
data fixups across 290 code bodies.

The dispatch experiment runs the 1001.REL transition at offset 0x2be88 on
private memory copies and a synthetic owner. Both the original code and C
stop before an unknown method. Only byte-identified methods execute.
The replay compares target, adjusted argument, owner fields, callback stores
and stopping point. It restores memory between cases. Across four captures,
1,610 of 5,548 cases returned fully and 3,938 stopped at unknown methods.
These probes do not establish which object belongs to any particular caller.

## Local handler tests

Run the following commands from the checkout after capturing the game.
The cache check also requires the extracted disc and the local compiler.

~~~sh
python check_cache.py ../../work/tlf ../../work/compiler/ziglang/zig.exe
python check_services.py
~~~

The captured kernel is identified by its exception vector, dispatcher,
service entries and handler digests. There is no kernel dump in the tree.
The reference executes the original FlushCache routine in a separate
Unicorn instance, observing barrier and cache requests instead of simulating
physical cache lines. The C implementation emits the same ordered operations.
The standalone wrapper produced 256 equal traces with constant output.
It contributes no new caller credit.

GetThreadId and PollSema use their captured kernel bodies. WaitSema tests
only the inner routine on paths that return without a context switch.
The reference stops on entry to the blocking path. No thread is woken
or suspended by this test. Across 16 snapshots, the table sweep saw four
thread IDs, 8,130 completed semaphore probes and 126 blocked waits.

The disc close path checks the callback against the observed table and
executes both the backend and descriptor release. Virtual dispatch in
1001.REL uses three specific method slots found in the first level.
The code accepts only the observed module layout and checked method
destinations. Other methods require their own implementation and tests.
Synthetic linked lists exercise the lookup, including an empty list,
different matching nodes and traversal to the end. The choice of object
type in the synthetic fixture does not establish its identity in play.
