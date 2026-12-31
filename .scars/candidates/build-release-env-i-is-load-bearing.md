---
id: 0
type: fence
title: The env -i allow-list in build-release.sh is load-bearing, ambient Go settings change the bytes unnoticed
severity: high
confidence: 0.9
created: 2026-12-31
authors: ["claude-code"]
anchors:
  - path: go/build-release.sh
evidence:
  - issue: 106
  - note: "review of the design: GOEXPERIMENT=nojsonv2, GOAMD64=v3, GOFLAGS=-tags=foo and GOFIPS140 each gave another hash from the same source and toolchain"
expires:
  condition: "Go records and verifies every setting that affects the output, so a changed environment fails the build"
  review_after: 2027-12-31
status: candidate
---

`go/build-release.sh` runs `go` under `env -i` and passes only a short list of
variables. It looks like needless strictness next to the version check.

The version check does not cover it. With `GOEXPERIMENT=nojsonv2` exported,
`go env GOVERSION` still reads the pinned version, `encoding/json/v2` drops out
and the binary has other bytes. Building twice cannot see it, both builds share
the environment.

Do not pass the caller's environment through. A new variable joins the
allow-list only if it cannot change the output. The hostile-environment build
in `cross-impl` and `conformance/build-release.test.mjs` check this.
