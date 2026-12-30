# First work queue

Search GitHub Issues for the ID and reserve it using [the claim protocol](CONTRIBUTING.md). Each heading can be used as an issue title. Open a separate issue for each task you actually want to work on.

### OF-01 · Test damaged SNR2 string tables
**Good first issue · Python · no disc.** Extend the synthetic fixture in test_frontier.py. Test an absent terminator before the relocation table and an empty exported name. Both must raise ValueError. Include a valid comparison case. Do not edit the real metadata.

### OF-02 · Explain the 100-candidate results in English
**Documentation · no disc.** Create docs/benchmark.en.md from results/hundred.csv and docs/experiment100.md. Recompute all five group totals and distinguish draft, object, placeholder screening and byte equality. Include the limitations of the four behavior checks.

### OF-03 · Validate repeated placements
**Data quality · no disc.** In a new test file, validate results/matches.csv. Require 64 hexadecimal characters per digest, unique (length, digest), and 1 ≤ modules ≤ bounded ≤ count. Add a synthetic failure case. Explain why 5,043 placements cannot be reported as 5,043 unique functions.

### OF-04 · Reproduce the triangle-distance candidate
**PS2 · own SCUS_975.58 copy.** Independently verify BIN/1001.REL offset 0xDC6B8, length 1168, against the matching row in results/matches.csv. Check evidence for both boundaries and identify relocation classes. Report only counts, digest, method and uncertainty. Do not paste assembly or copy OpenRAC source.

### OF-05 · Diagnose two m2c failures
**Compiler tools · own copy for reproduction.** Compare rows 018 and 074 from the hundred-candidate run. Document what jump-table metadata is missing. Produce a minimal original synthetic example or a reproducible explanation. Keep real inputs and generated files local.

### OF-06 · Review the REL sample selection
**Python · no disc.** Build synthetic local JAL targets for rel_sample.py. Test an in-range loop, an out-of-range branch and padding following a return delay slot. Record which candidates survive and why. Preserve the original benchmark seed.
