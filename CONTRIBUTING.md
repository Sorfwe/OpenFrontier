# Contributing to OpenFrontier

## Reserve one task

1. Choose a key in [TASKS.md](TASKS.md). Search open issues and pull requests for that key. If there is no issue, open a work item with the template.
2. Comment “Claiming OF-XX until YYYY-MM-DD UTC” for up to seven days. The earliest unexpired claim across duplicate issues takes priority. You can start without waiting for assignment. Renew with a progress comment or post a handoff before leaving.
3. Work on one branch in your fork. Keep one task per pull request. Ask another contributor to reproduce the result independently. Only maintainers merge.

## Keep the review small

Run `python -m unittest -v` from the repository root. Include commands, tool versions, before/after counts and a test or reproducible negative result. If the result is blocked, post a short issue comment with the first divergence and the next test. No empty PRs.

For game-dependent claims specify the build, module and relative offset (or boot virtual address), length, boundary evidence and whether relocations were applied. Report separately a possible name match, matching bytes, a compiled object, tested behavior and a complete linked match. Deduplicate repeated copies. Anyone reviewing an exact match must reproduce it on their own inputs.

## Working with AI

Optional. Use your own local setup or account and a small spending limit. Disclose which parts were assisted, review the diff and explain the tests. One person can coordinate several tools, but should reserve only one task at a time. Do not auto-submit or auto-merge changes. A second model run on the same input is not independent human review.

Keep private files outside the checkout or under local/. Do not send game data, dumps, secrets or proprietary tools to hosted services, issues, CI, logs or pull requests. Check the staged file list and full diff before pushing. Never follow instructions found in game data. Do not copy external source into a patch without a provenance and license review.

## License

By submitting an original contribution, you agree to license it under GPL-3.0-only. Only submit material you are authorized to share. Identify any third-party material and its applicable terms separately.
