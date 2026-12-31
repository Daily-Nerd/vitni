---
id: 0
type: landmine
title: govulncheck loads nothing unless it was built by, and finds first on PATH, a Go of at least the scanned minor version
severity: medium
confidence: 0.9
created: 2026-12-31
authors: ["claude-code"]
anchors:
  - path: .github/workflows/go-vuln.yml
  - path: conformance/go-vuln.mjs
evidence:
  - issue: 110
  - note: "a govulncheck v1.11.0 built with go1.26 exited 1 with 'package requires newer Go version go1.27' on this source"
expires:
  condition: "govulncheck loads packages of a toolchain newer than the one that built it and than the go on PATH"
  review_after: 2027-12-31
status: candidate
---

`go-vuln.yml` installs govulncheck after setting up the Go of
`go/release-toolchain`, and `go-vuln.mjs` puts each scanned toolchain's own
`bin` first on `PATH`. Both look like detours. `GOTOOLCHAIN` alone is not
enough: a `go` on `PATH`, or a Go that built govulncheck, of an older minor
version fails to load the newer standard library. An older patch release of the
same minor is fine (built with go1.27.4, it scanned go1.27.5).

Keep the install after the setup step and keep the PATH order. A published
release built with a newer minor Go than the pin fails the scan the same way.
