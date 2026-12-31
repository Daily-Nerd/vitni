---
id: 0
type: landmine
title: An empty ref makes actions/checkout take the triggering commit, so a job fed by an output can publish an unjudged commit
severity: high
confidence: 0.9
created: 2026-12-31
authors: ["claude-code"]
anchors:
  - path: .github/workflows/release.yml
evidence:
  - issue: 108
  - note: "review of the release gate: an empty go_sha would have checked out the commit that started the run"
expires:
  condition: "actions/checkout fails on an explicitly empty ref, or release.yml stops passing commits between jobs as outputs"
  review_after: 2027-12-31
status: candidate
---

`actions/checkout` with `ref: ${{ needs.x.outputs.sha }}` does not fail when
the output is empty. It falls back to the commit that started the run, and the
job goes on to build and publish that commit, which nothing judged.

In release.yml the gate writes `npm_sha` and `go_sha`, and one of the two is
empty on a dispatch that names a single input. Every job that reads one of
them must also require it in its own `if:`, for example
`needs.gate.outputs.go_sha != ''`. A successful `gate` result is not enough.
`conformance/release-workflow.test.mjs` lists each job's condition; a new
publishing job needs its line there.
