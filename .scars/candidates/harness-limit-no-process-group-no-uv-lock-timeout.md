---
id: 0
type: deadend
title: Bound a harness verifier call with spawnSync timeout and SIGKILL, not a process group or UV_LOCK_TIMEOUT
severity: medium
confidence: 0.8
created: 2027-01-01
authors: ["claude-code"]
anchors:
  - path: conformance/harness.mjs
  - path: conformance/compare.mjs
evidence:
  - note: "issue 112: design review of the harness time limit rejected both approaches before they were built; neither was run in this repository"
expires:
  condition: "the harness reaps leftover verifier processes in a way that keeps the caller's terminal signals, or a failed call no longer lets the run continue"
  review_after: 2027-07-01
status: candidate
---

Every verifier call has a per-call `timeout` with `killSignal: "SIGKILL"`, and the
first timeout ends the run. Two other designs were tried on paper and dropped.

1. Running the suite inside a detached launcher or process group, to reap the
children a killed wrapper leaves behind. A detached child is in a new session, so
SIGQUIT, SIGTSTP and a SIGKILL aimed at the caller's process group no longer reach
the suite, which keeps running after the caller believes it is gone.

2. Setting `UV_LOCK_TIMEOUT` below the harness limit so uv explains a held cache
lock. uv then fails by itself. A lock held from the start fails `profiles`, a hard
stop, but one taken later is a RUNERR per vector and costs that wait on each one.

Instead: keep the per-call limit and the stop at the first timeout. A leftover
child is at most one per run, and the TIMEOUT line says it may exist (issue 112).
