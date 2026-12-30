# Third-party notices

OpenFrontier is an independent project. No endorsement by Sony, Naughty Dog, High Impact Games, OpenRAC or OpenGOAL is implied. Game names and trademarks identify the works studied. A license on project software does not grant rights to the game, its assets or third-party tools.

## OpenRAC reference material

Both pinned license files include the following attribution.

> Copyright (c) 2026 Kryštof "Lynder063" Malinda

- [Size Matters at 9c5b602](https://github.com/OpenRAC/rac5-sm-decomp/tree/9c5b60235146f9eb94f9092f1493db0f7131e355) · [GPLv3 and exceptions](https://github.com/OpenRAC/rac5-sm-decomp/blob/9c5b60235146f9eb94f9092f1493db0f7131e355/LICENSE) · [notices](https://github.com/OpenRAC/rac5-sm-decomp/blob/9c5b60235146f9eb94f9092f1493db0f7131e355/THIRD_PARTY_NOTICES.md)
- [Secret Agent Clank at 9de94f5](https://github.com/OpenRAC/rac-sac-decomp/tree/9de94f567960af87090237fde21b027a3a537307) · [GPLv3 and exceptions](https://github.com/OpenRAC/rac-sac-decomp/blob/9de94f567960af87090237fde21b027a3a537307/LICENSE) · [notices](https://github.com/OpenRAC/rac-sac-decomp/blob/9de94f567960af87090237fde21b027a3a537307/THIRD_PARTY_NOTICES.md)

The OpenFrontier comparison of 2026-12-30 selects and joins data from the pinned config/boot and config/levels tables. It derives a shared name list in baseline.json, candidate names in results/boot.csv and comparisons of lengths, hashes and source paths in results/matches.csv. The original inputs and methods are identified by sources.json, references.py and reuse.py. See docs/reuse.md for differences between the catalogues. These tables are not upstream releases.

Neither full OpenRAC tree nor any of its game implementations, libgcc, Newlib or SDK files are shipped. File-specific notices and exceptions in the upstream projects remain applicable to their respective material. Do not assume one project-wide license covers every external file.

## Separately installed tools

The benchmark uses m2c and its local m2c_macros.h, Rabbitizer, Capstone, pyelftools, Unicorn, Zig/Clang and tiktoken. Their source and binaries are not bundled. See requirements-stage3.txt and docs/reproduce.md.
