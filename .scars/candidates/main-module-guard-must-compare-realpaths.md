---
id: 0
type: landmine
title: A main-module guard that compares plain paths exits 0 through a symlink without judging anything
severity: high
confidence: 0.9
created: 2026-12-31
authors: ["claude-code"]
anchors:
  - path: conformance/release-gate.mjs
evidence:
  - issue: 108
  - note: "mutation run: replacing the realpath compare with a plain one made the symlink test fail"
expires:
  condition: "the script stops being importable by its tests and calls main unconditionally"
  review_after: 2027-12-31
status: candidate
---

`release-gate.mjs` is both run by release.yml and imported by its tests, so it
calls `main` only when it is the started module. Node resolves
`import.meta.url` to the real file, while `process.argv[1]` keeps a symlinked
path. A plain compare then does not match, `main` never runs and the process
exits 0: a gate that passes without having looked at anything, and a
completion check that reports everything published.

Keep `realpathSync` on both sides. Do not "simplify" the guard. The test that
starts the script through a symlink in `conformance/release-gate.test.mjs`
must stay.
