# Agent work order

Read TASKS.md and CONTRIBUTING.md. Work only on the task selected by the human. Default to the offline synthetic suite. Do not read private game inputs unless the user explicitly assigns a local disc task. Never upload those inputs, generated disassembly, game code or secrets. Do not call paid model APIs or launch more agents without the operator's approval.

Keep the diff small. Avoid modifying the reference CSVs or expected counts just to make tests pass. Do not change CI, install toolchains, commit, push, open issues or contact anyone unless the operator explicitly asks. Stop after two unsuccessful approaches and report the first reproducible failure.

Run python -m unittest -v. Return the task ID, changed files, evidence, limitations, exact reproduction command and next unresolved question. A human reviews all changes.
