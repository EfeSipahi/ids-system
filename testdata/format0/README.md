# Configurations of format 0, for tests

Copies of `configs/crs-first-engine.json`, `configs/csic-shop.json` and `testdata/crs-tests.json` as they were on 6 December 2026, before they were converted to format 1 (`docs/engine/policy-format.md`). The tests that read or convert a file of format 0 use them.

Their paths are relative to `configs/` (`crs-tests.json`: to `testdata/`), where they came from, so they are never loaded where they are: a test copies one into a `configs` folder of its own, or resolves its paths against the folder it came from. The `records` folder of `crs-first-engine.json` and `csic-shop.json` would then be the repository's `records/`, which holds the user's records; a test that writes records gives its own folder.
