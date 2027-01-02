# OpenFrontier

Independent research into the US PlayStation 2 release of **Jak and Daxter: The Lost Frontier** (SCUS_975.58). Our immediate goal is to make small claims about the game code independently reproducible. There is no playable port.

[Pick a task](TASKS.md) · [How to contribute](CONTRIBUTING.md) · [Agent instructions](AGENTS.md) · [Русская документация](README.ru.md)

## Block 01

The first integration block now covers 807 of 1,945 callers and 1,403 of 4,067 direct call sites under offline differential tests. These counts measure limited behavior checks. They do not establish a playable build or binary equivalence.

[Progress](docs/progress.md) · [Reproduce the checks](docs/links01.md) · [Local PCSX2 workflow](docs/pcsx2.md)

## What we found

We compared the boot ELF and 53 SNR2 modules against public metadata from [Size Matters](https://github.com/OpenRAC/rac5-sm-decomp) and [Secret Agent Clank](https://github.com/OpenRAC/rac-sac-decomp). **184 distinct fragments** of 32 bytes or more agree with Secret Agent Clank in length and SHA-256 and have additional boundary evidence. They occur in 5,043 placements. Repeated placements do not count as new functions. Relocations and call targets still need checking.

Our 100-candidate trial produced 98 m2c drafts and 50 compiled objects. None reproduced the exact original code with the tested Clang configuration. Four selected routines passed limited behavior tests, two with an adaptation for the PS2 multiply instruction. These numbers are not a game completion percentage.

- [Follow-up: three memory card routines and 66,850 behavior checks](docs/memcard.md)
- [Evidence for candidate matches](results/matches.csv)
- [Per-candidate experiment results](results/hundred.csv)
- [Pinned reference revisions](sources.json)
- [Method and limitations in Russian](docs/experiment100.md)

## Help in 15 minutes

With Python 3.11 or newer, run the following from the project root.

~~~sh
python -m unittest -v
~~~

The offline suite uses synthetic data and metadata. No disc, model subscription or compiler is required. Try **OF-01** first. People who want to use an AI assistant run it themselves and remain responsible for their work. No API keys, compute accounts or game data are shared.

## Scope and provenance

This is independent of Sony, High Impact Games, Naughty Dog, OpenRAC and OpenGOAL. No game files or proprietary toolchains are distributed. Use your own copy for disc-based checks. See [source notes](SOURCES.md) before proposing reuse.


## Reproduce the comparison

See [the English guide](docs/reproduce.md) for the pinned OpenRAC revisions, local-only checks and interpretation of the results. Raw disassembly, draft C, original game files and the historical pilot C models are excluded.

## License

Original OpenFrontier contributions are licensed under [GPL-3.0-only](LICENSE). Third-party material retains its own terms. See [notices](THIRD_PARTY_NOTICES.md).
