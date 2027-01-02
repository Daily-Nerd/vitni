# Contributing

Two independent full reference implementations (Go at `go/`, the module root
for a clean `go get`, and TypeScript at `ts/`, zero runtime deps) with **no
shared code by design**, plus a verify-only Python verifier (`py/vitni_verify.py`,
one file, standard library only). The conformance suite is the contract: any
change the implementations must agree on lives in `conformance/vectors/` as a
vector.

## Setup

```bash
git clone https://github.com/Daily-Nerd/vitni.git
cd vitni
```

Go 1.21+ and Node 20+ cover the implementations; the workflow tests under
`conformance/` also need `jq`. The conformance-vector
generators are Python, driven by [uv](https://docs.astral.sh/uv/) — no pip,
no manual venvs.

## Tests

```bash
cd go && go test -count=1 ./... # Go suite (includes vector-driven tests)
cd ts && npm install && npm run build && npm test
uv run --no-project --python 3.10 python -I -m unittest discover -s py/tests -t py
uv run --no-project --python 3.13 python -I -m unittest discover -s py/tests -t py
```

The Python suite needs nothing but the standard library (and `node`, which the
number-layout differential test runs; a missing `node` is a failure, not a
skip). A second-oracle check against the `cryptography` package lives apart in
`py/tests_cross` so the gating suite stays stdlib only:

```bash
uv run --no-project --python 3.13 --with cryptography==50.0.2 python -I -m unittest discover -s py/tests_cross -t py
```

## Conformance harness

The cross-implementation check: every verifier must produce byte-identical
output on every vector it declares (the Python verifier declines the commands it
does not implement with an exact `unsupported_profile`):

```bash
mkdir -p bin && (cd go && go build -o ../bin/vitni-verify-go ./cmd/vitni-verify)
(cd ts && npm run build)
REQUIRE_IMPLS=go,ts,py PY_VERIFY="uv run --no-project --python 3.13 python -I py/vitni_verify.py" node conformance/compare.mjs
# expect: `impls: go ts py` and all vectors pass (the harness prints the count)
```

`REQUIRE_IMPLS` is the one list of implementations that must run: a listed
implementation that did not run fails the harness (`IMPL-MISSING`), so dropping
one is not a smaller run. CI sets `REQUIRE_IMPLS=go,ts,py` and runs the command
above on both Python 3.10 and 3.13. Without it, `node conformance/compare.mjs`
runs Go and TypeScript, adds Python when `PY_VERIFY` is set, and checks each
floor in `floors.json` for the implementations that ran, so a Go and TypeScript
only run needs no Python.

## Vendoring the Python verifier

`py/vitni_verify.py` is one file with no dependencies, meant to be copied into
another project:

- Fetch it at a release tag, never `main`, and store its sha256
  (`shasum -a 256 py/vitni_verify.py`) in a test constant that hashes your copy
  and fails on a mismatch. The file carries no version stamp, so a release that
  does not touch it keeps the same hash.
- Give your copy `eol=lf` in `.gitattributes` (`py/vitni_verify.py text eol=lf`
  here) and do not run a formatter over it: any byte change changes the hash.
- Run it as `python -I vitni_verify.py <command>`, or import `verify`. The
  result line says what happened: `{"valid":true}` is verified,
  `{"valid":false}` is failed, and any `{"error":...}` is unable (no judgement
  was made).
- `verify-batch` answers many independent `verify` questions in one process
  (`{"questions":[...]}` in, `{"results":[...]}` out, at most 65536 questions);
  it avoids one process start per receipt. See `conformance/CONTRACT.md`.
- ES256 is raw R||S (64 bytes), never DER. Commands it does not implement
  (`sign`, `keygen`, `verify-chain`, `sse-outputs-hash`, `a2a-artifact-hash`,
  `cost-canon`) answer `unsupported_profile` without reading stdin.

## Regenerating vectors

Only needed when the wire format changes. Generators are deterministic
(Ed25519 by construction, ES256 via RFC 6979) — regeneration is byte-for-byte
idempotent, so a dirty `git status` after a re-run means a real change:

```bash
cd conformance/vectors
uv run --no-project python _gen.py
uv run --no-project python _gen_a2a.py
uv run --no-project --with cryptography==50.0.2 --with ecdsa==0.19.2 python _gen_verify.py
uv run --no-project --with cryptography==50.0.2 --with ecdsa==0.19.2 python _gen_chain.py
uv run --no-project python _gen_batch.py
```

`_gen_batch.py` reads the `verify` vectors back, so it runs after
`_gen_verify.py`. The `cryptography` and `ecdsa` pins are the single place the
generator dependency versions live; CI runs the same commands. To check that
every vector is owned by a generator, delete `conformance/vectors/*.json`,
rerun the five commands, and require an empty
`git status --porcelain conformance/vectors`.

Every wire-visible feature needs a vector; a wire feature without a Go≡TS
vector is scope creep. Wire literals (`v`, the MCP `_meta` key) flip only in
a protocol revision, never mixed within one.

## CI gates

Every PR runs the conformance harness (`cross-impl`: build both
implementations, run their test suites, then `compare.mjs`), the Go tests on
the minimum Go of `go/go.mod` (`go-minimum`) and the PR convention check
(`pr-validation.yml`):

- PR body links an issue labeled `status:approved` (`Closes #N`)
- exactly one `type:*` label on the PR
- conventional-commit title (squash-merge makes it the commit subject)
- branch named `type/description` (lowercase)

Scars-only PRs (`.scars/` moves) skip the issue gates; release-please PRs are
exempt entirely.

`cross-impl` also lints the scars, on every PR (scars-only ones included) and on
every push to `main`. Errors fail the job; warnings are printed and pass. The
command, which also runs locally:

```sh
uvx --exclude-newer 2027-01-01T00:00:00Z --from scar-cli==0.43.0 scar lint
```

The date freezes the tool's dependencies. Move it together with the version.

Lint reads only `.scars/*.md` and `.scars/candidates/*.md` at the repo root, and
at the top level it skips `README.md`, `template.md` and names starting with `_`.
A scar anywhere else would pass unread, so `conformance/scar-files.test.mjs` fails
on any other tracked file under a `.scars` directory. The support files
`README.md`, `template.md`, `config.json` and `candidates/.gitkeep` are allowed
and never linted, so a scar must not live in one of them.

### Pipeline invariants

What the pipeline promises. A change to a workflow or to the build must keep
every row true, or change the row in the same pull request.

| # | Invariant | Enforced by | Tested by |
|---|---|---|---|
| I1 | The binary CI tests and the binary we publish use the same toolchain and recipe. darwin/arm64 is compiled in CI, never run. | `go/build-release.sh`, the only build path in CI and in releases, reading `go/release-toolchain` | the all-workflow test in `conformance/workflow.test.mjs`; the fake-`go` tests in `conformance/build-release.test.mjs` |
| I2 | Ambient Go settings cannot change the bytes. | the `env -i` allow-list in `go/build-release.sh` | the hostile-environment build and `cmp` in `cross-impl`; `conformance/build-release.test.mjs` |
| I3 | The declared minimum Go passes the Go tests. | job `go-minimum` in `conformance.yml` | `conformance/workflow.test.mjs` |
| I4 | `release.yml` publishes no npm package, Go tag or binary from a commit without a successful push run of `conformance.yml` on `main`. darwin/arm64 is compiled there, never run. An edited `release.yml` dispatched from a branch skips the gate. | job `gate` running `conformance/release-gate.mjs` | `conformance/release-gate.test.mjs`; `conformance/release-workflow.test.mjs` |
| I5 | npm, `go/v*` and the binaries come from the commit the gate judged. On a release that is the commit `v*` points to. Provenance names the commit the run started from. | `gate` reads release-please's `sha`; the later jobs check out its `npm_sha` and `go_sha` | `conformance/release-gate.test.mjs`; `conformance/release-workflow.test.mjs` |
| I6 | A scan result counts only if govulncheck exited 0 on the expected Go, in source mode at symbol level, and read an advisory from the official database. | `conformance/go-vuln.mjs` | `conformance/go-vuln.test.mjs` |
| I7 | An advisory the verifier's code reaches, on `main` or in the published binary, fails the scheduled scan. | `conformance/go-vuln.mjs`, exit code | `conformance/go-vuln.test.mjs` |
| I8 | The token with which `go-vuln.yml` writes issues shares no job with pull request code or a third-party tool. | its own job `report`, on `main` only. The limit: anyone with push access can edit `go-vuln.yml` on a branch and give a job `issues: write`, which a fork cannot. | `conformance/go-vuln-workflow.test.mjs` |
| I9 | A release run fails unless every job that publishes what it was asked for ended in success. | job `release-complete` | `conformance/release-gate.test.mjs`; `conformance/release-workflow.test.mjs` |
| I10 | A scan result that is missing, malformed or has a subject not judged never changes the tracking issue. | the report in `conformance/go-vuln.mjs` | `conformance/go-vuln.test.mjs` |
| I11 | A scar or scar candidate that `scar lint` reports as an error cannot be merged into `main`, and no tracked file under a `.scars` directory goes unread, other than the support files `README.md`, `template.md`, `config.json` and `candidates/.gitkeep`. The limits: the earlier steps of `cross-impl` run code from the pull request, which could delete the scars or shadow `uvx`; and a pull request runs its own copy of the workflow and of the tests, so an edit to the workflow alone can skip the step or the tests. Only review stops these. | `scar lint` as the last step of `cross-impl`, a required check; `conformance/scar-files.test.mjs` for unread files | `conformance/workflow.test.mjs` (the step is present, last, pinned and not softened); `conformance/scar-files.test.mjs` |
| I12 | Every verifier call made by `runSuite` is abandoned at 120 s, its direct child SIGKILLed (in the grandchild case nothing is left to kill), and the first such timeout ends the run. The limits: a wrapper such as `uv run` killed this way can leave its own child running, at most one such leftover per run; an output that overflows the 64 MiB buffer is ended with SIGKILL too, which can also leave a wrapper's child running, and on a vector call that failure does not stop the run; a process in uninterruptible sleep defers SIGKILL, so control may return later than 120 s; callers outside `runSuite` are not covered (`conformance/live.test.mjs` carries the same limit on its direct calls, `ts/test/cli-bin.test.mjs` has none); the harness process itself has no limit, and in CI the job limit of I13 is what bounds it. | `spawnImpl` (the limit) and `runSuite` (ending the run) in `conformance/harness.mjs` | `conformance/harness.test.mjs` |
| I13 | Every workflow job has a time limit of at most 30 minutes, and the `gate` job's is longer than the gate's own deadline. The limit: a pull request runs its own copy of the workflows and of the tests. | `timeout-minutes` on each job | `conformance/workflow.test.mjs` |
| I14 | Every verifier call made by `runSuite` gets its input as a regular file on stdin, so whether the verifier reads it has no effect on the call, and every error `spawnSync` reports fails the call. The limits: the harness cannot tell how much of stdin a verifier read, so an answer given from a prefix is caught only if it is wrong for its vector; one read of a file can return the whole input, so a verifier that reads stdin only once can pass here and still judge a prefix for a caller that pipes; it needs a writable temporary directory, and a run that cannot write an input ends with an error and no report. | `inputFile` and `spawnImpl` in `conformance/harness.mjs` | `conformance/harness.test.mjs` |

## Vulnerability scan

`go-vuln.yml` runs `govulncheck` every day, on demand and on pull requests that
touch the pin or the scan. It judges `./cmd/vitni-verify` for linux/amd64
twice: the tree on `main` with `go/release-toolchain`, and the latest published
Go release, with the source of its tag and the Go version read from its binary.
A pull request run judges the tree only. darwin/arm64 is not scanned.

- An advisory the code **reaches** fails the run. The fix is a `fix` release
  built with a Go that has the fix. While no Go has the fix yet, the scan stays
  red every day until one ships.
- An advisory the code does **not** reach is reported and the run stays green.
  Move the pin in a `ci` commit, which releases nothing. The next release is
  clean.
- A scan that did not demonstrably run is a failure, never "clean". The log
  says which subject was not judged and why.

On `main` the job `report` keeps one tracking issue, opened and assigned by the
workflow. It is open while `main` has any advisory or the published binary has a
reachable one, and the workflow closes it when neither is true. Closing it by
hand acknowledges what it lists: it stays closed, and after the advisories, the
published tag or a Go version change, a new issue is opened if something still
needs action. A reachable advisory still fails every run. The issue is found by
its author and the hidden marker on the first line of its description, so leave
that line alone.

A re-run judges the old commit, skips the report and can end green without
touching the issue, so to try again, start a new run on `main`.

To run the scan locally, install the `govulncheck` version named in
`go-vuln.yml` with a Go of at least the minor version of the pin, fetch the tags and run
`GITHUB_REPOSITORY=Daily-Nerd/vitni node conformance/go-vuln.mjs scan`. It
writes `go-vuln.json` in the current directory.

GitHub disables schedules in a public repository after 60 days without
activity, so a check outside this repository is meant to watch the scan. Its
interface: ask
`GET https://api.github.com/repos/Daily-Nerd/vitni/actions/workflows/go-vuln.yml/runs?event=schedule&branch=main&status=success&per_page=1`
without a token, and alert when the newest `created_at` is more than three days
old, the list is empty or the request fails. It also fires when scheduled scans
have been red for three days, because of a reachable advisory or a broken scan,
so look at the workflow's runs first. Switch it on only after the first green
scheduled run: before that the list is empty and it fires at once. The query
uses the file name, so `go-vuln.yml` is frozen.

## Releases

release-please, whole-repo lockstep: any change to either implementation bumps
the single repo version. Tags `v*` (repo + npm) and `go/v*` (Go module) mint
together; npm publishes via OIDC trusted publishing — no tokens, no manual
steps.

Before anything is published, job `gate` takes the commit of the release,
requires it to be on `main` and reads that commit's push run of
`conformance.yml`. A successful run lets the release continue, any other result
stops it. While the run is still going, or missing, or the API fails, the gate
asks again every 15 seconds and gives up after 20 minutes. A tag that does not
exist is refused at once. A stopped release leaves only the `v*` tag and its
GitHub release, source only.

Not yet seen in a real release: the gate waiting for a conformance run that is
still in progress. On 0.7.4 that run had finished before the gate asked.

A dispatch of the release workflow takes `publish_ref` (a tag to publish to
npm, which needs no `go/release-toolchain`) and `go_tag`. Both go through the
gate. With both set, one tag that does not pass blocks both.

### When the release gate stops a release

GitHub documents that **Re-run failed jobs** also re-runs the jobs that depend
on them but says nothing about skipped ones. On 0.7.4 it did start them: the
`release-please` job failed, the gate and every publishing job were skipped,
and the re-run ran them all. That is one observation, so if the jobs below a
failure do not start, use the dispatch and by-hand steps of this section.

On the failed attempt of 0.7.4, `release-complete` was green, because it
expects nothing when no release was reported. Do not read it as proof of a
release.

- **The release-please job itself is red.** First check whether the `v*`
  release for the version in `ts/package.json` at that run's commit exists
  (`gh release view vX.Y.Z -R Daily-Nerd/vitni`; only `release not found`
  means it does not exist). Check the release, not the tag: the job can
  leave the tag without a release. On 0.7.4 it failed right after
  `Creating 1 releases` with `release-please failed:` and an empty message. It
  left the tag `v0.7.4` on the release commit, no GitHub release, and the
  release pull request still labelled `autorelease: pending`. The cause is
  unknown. The action prints only the error's message, so the HTTP status
  was not logged, and release-please does not retry the create-release call.
  If the release exists, do not re-run the job: a re-run can end green with
  nothing published. Use `publish_ref` for npm and the by-hand steps below for
  Go. If
  it does not, nothing was released yet: re-run the failed jobs with
  `gh run rerun <run id> --failed --debug` (`--debug` adds step debug logging,
  not the HTTP status) and check that the release appears.
  The rest of the run should then go through the gate.
- **Flaky conformance run.** Re-run that conformance run. When it is green, open
  the `release` run and choose **Re-run failed jobs**, within 30 days of the
  run. Never **Re-run all jobs**: release-please finds nothing new to release,
  everything below it is skipped, and the run ends green having published
  nothing. A red conformance run older than 30 days cannot be re-run; only a
  new release helps.
- **Real failure.** Fix forward with a new release. The red version stays
  source only.
- **Only npm failed.** Dispatch the release workflow with
  `publish_ref=vX.Y.Z`.
- **Only the binaries failed.** Re-run the failed jobs, or dispatch the release
  workflow with `go_tag=go/vX.Y.Z`.
- **`tag-go` stopped halfway.** Run `git fetch origin --tags` first, or a tag
  that exists only on GitHub looks missing. If the tag `go/vX.Y.Z` already
  exists, check that `git rev-parse 'go/vX.Y.Z^{commit}'` is the release
  commit, run only the `gh release create` command below, then dispatch
  `go_tag=go/vX.Y.Z`. If the tag does not exist, re-run the failed jobs.
- **The gate itself blocks a good release**, because of a bug in the gate or
  because the 30 days are over. A re-run uses the old script, so fix the gate on
  `main` first. npm is covered by the `publish_ref` dispatch. For the Go module,
  check that the conformance run of the release commit passed, then make the tag
  and its release by hand:

  ```bash
  git fetch origin --tags
  sha=$(git rev-parse 'vX.Y.Z^{commit}')
  gh run list --workflow conformance.yml --commit "$sha" --event push --branch main
  git tag -m "go/vX.Y.Z" go/vX.Y.Z "$sha"
  git push origin go/vX.Y.Z
  gh release create go/vX.Y.Z --title go/vX.Y.Z \
    --notes "Go module release tracking @daily-nerd/vitni@X.Y.Z. Changelog: CHANGELOG.md."
  ```

  Then dispatch with `go_tag=go/vX.Y.Z`. The binaries still pass the gate.

### Release binaries

This applies to releases after `go/v0.7.3`. For `go/v0.7.0` to `go/v0.7.3`,
the rebuild command is in that release's notes.

The released `vitni-verify` binaries are built by one script, with the Go
version in `go/release-toolchain`. To rebuild one, take a clean checkout of the
`go/v*` tag (an untracked `.go` file in the package changes the hash) and run:

```bash
GOOS=linux GOARCH=amd64 go/build-release.sh "$PWD/vitni-verify"
```

The script reaches the Go module proxy directly. It ignores proxy and
`GOPROXY` settings, so it cannot run behind a proxy or against a mirror.

To move to a new Go, change `go/release-toolchain` and nothing else. Every
binary hash changes with it, and users get it with the next release. The
`go_tag` dispatch of the release workflow works only for tags that contain that
file, which means releases after `go/v0.7.3`.

Frozen for outside users: the asset names
`vitni-verify_<version>_<os>_<arch>`, `SHA256SUMS`, the paths
`go/release-toolchain` and `go/build-release.sh`, and the check names
`cross-impl` and `go-minimum`.
