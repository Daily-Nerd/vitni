---
id: 0
type: fence
title: The release commit is release-please's sha output, never GITHUB_SHA
severity: high
confidence: 0.9
created: 2026-12-31
authors: ["claude-code"]
anchors:
  - path: .github/workflows/release.yml
evidence:
  - issue: 108
  - note: "release-please tags the release PR's merge commit (mergedPullRequest.sha, src/strategies/base.ts) and outputs it as sha"
expires:
  condition: "release-please tags the commit that triggered the run, or release.yml stops using release-please"
  review_after: 2027-12-31
status: candidate
---

The gate takes the commit from `needs.release-please.outputs.sha`, although
`GITHUB_SHA` looks like the obvious value and is usually the same.

They differ when release-please fails on the release merge commit M and a
later push P picks the release up. `v<version>` is then on M, while
`GITHUB_SHA` is P. Using `GITHUB_SHA` would judge, tag and publish P under a
version whose `v*` tag points at M.

Do not replace the output with `GITHUB_SHA` or `github.sha`, and do not add it
as a fallback when the output is empty: an empty value must fail the gate.
