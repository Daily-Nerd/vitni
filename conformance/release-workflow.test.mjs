// Guards on the binary-release jobs of .github/workflows/release.yml: the
// build must stay reproducible and checked, assets must never be silently
// overwritten, and permissions must stay scoped per job. Text-level on
// purpose: these are the properties that must survive an edit.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { jobText, runScript, stepNamed } from "./workflow-text.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WORKFLOW = readFileSync(join(ROOT, ".github", "workflows", "release.yml"), "utf8");

const job = (name) => jobText(WORKFLOW, name);

test("job() isolates one job", () => {
  assert.match(job("publish-npm"), /npm publish --provenance/);
  assert.doesNotMatch(job("publish-npm"), /build-release\.sh/);
  assert.throws(() => job("no-such-job"), /not found/);
});

test("the binaries are built with the Go version of the pin file", () => {
  const b = job("build-binaries");
  assert.match(b, /uses: actions\/setup-go@v5\n        with:\n          go-version-file: go\/release-toolchain\n/);
  assert.match(b, /cache: false/);
});

// The flags live in go/build-release.sh and are asserted in
// build-release.test.mjs. Here: the job builds only through that script.
test("the binary is built by the recipe script, twice, and the hashes must match", () => {
  const b = job("build-binaries");
  assert.match(b, /for n in 1 2; do\n\s+GOCACHE="\$RUNNER_TEMP\/gocache\$n" go\/build-release\.sh "\$GITHUB_WORKSPACE\/build\$n\/\$name"\n\s+done/,
    "each build needs its own cache or the second build proves nothing");
  assert.match(b, /sha256sum/);
  assert.match(b, /if \[ "\$h1" != "\$h2" \]; then/);
  assert.match(b, /differ/, "a differing hash must produce an explicit failure");
});

const PIN_CHECK = "The tag carries the release toolchain pin";

test("a tag without the pin file fails the build early with a clear message", () => {
  const b = job("build-binaries");
  const step = stepNamed(b, PIN_CHECK);
  assert.ok(b.indexOf(PIN_CHECK) < b.indexOf("uses: actions/setup-go@"), "checked before setup-go reads the file");
  assert.match(step, /TAG: \$\{\{ needs\.go-release\.outputs\.tag \}\}/);
  const script = runScript(step);
  const dir = mkdtempSync(join(tmpdir(), "vitni-pin-"));
  try {
    const run = () => spawnSync("bash", ["-e", "-c", script], { cwd: dir, encoding: "utf8", env: { PATH: process.env.PATH, TAG: "go/v0.0.1" } });
    const without = run();
    assert.equal(without.status, 1);
    assert.match(without.stdout, /::error::go\/v0\.0\.1 has no go\/release-toolchain/);
    mkdirSync(join(dir, "go"));
    writeFileSync(join(dir, "go", "release-toolchain"), "0.0.0\n");
    assert.equal(run().status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the go_tag input says which tags work", () => {
  const input = WORKFLOW.match(/^      go_tag:\n        description: "(.*)"$/m);
  assert.ok(input, "go_tag input description");
  assert.match(input[1], /go\/release-toolchain/);
  assert.doesNotMatch(input[1], /go\/v\d/, "no example tag: none that predates the pin file works");
});

test("the release notes name the recipe script and the pin file", () => {
  const notes = job("release-assets");
  assert.match(notes, /go\/build-release\.sh/);
  assert.match(notes, /go\/release-toolchain/);
});

test("no asset is overwritten", () => {
  assert.doesNotMatch(WORKFLOW, /--clobber/);
});

test("permissions are scoped per job", () => {
  const b = job("build-binaries");
  assert.match(b, /id-token: write/);
  assert.match(b, /attestations: write/);
  assert.match(b, /contents: read/);
  assert.doesNotMatch(b, /contents: write/);
  const p = job("release-assets");
  assert.match(p, /contents: write/);
  assert.doesNotMatch(p, /id-token|attestations/);
  assert.match(job("go-release"), /permissions: \{\}/);
});

test("provenance is attested for each binary and the verify text is published", () => {
  assert.match(job("build-binaries"), /uses: actions\/attest-build-provenance@/);
  const p = job("release-assets");
  assert.match(p, /gh attestation verify/);
  assert.match(p, /--repo Daily-Nerd\/vitni/);
  assert.match(p, /SHA256SUMS/);
});

test("the npm escape hatch survives and a dispatch must name something to do", () => {
  assert.match(WORKFLOW, /publish_ref:/);
  assert.match(WORKFLOW, /go_tag:/);
  assert.match(job("publish-npm"), /github\.event\.inputs\.publish_ref != ''/);
  assert.match(job("dispatch-inputs"), /exit 1/);
});

test("the release workflow carries no em-dash", () => {
  assert.ok(!WORKFLOW.includes(String.fromCharCode(0x2014)));
});

// A job with no `if:` runs only when every ANCESTOR succeeded, not just its
// direct needs. On a go_tag dispatch release-please and tag-go are skipped,
// so a plain job below go-release is skipped too and the run still ends
// green. Every job below tag-go must say what it waits for, and `always()`
// is out because it also runs after a cancel.
test("jobs below a skippable job gate on their direct needs, not on every ancestor", () => {
  assert.doesNotMatch(WORKFLOW, /always\(\)/);
  for (const name of ["go-release", "build-binaries", "release-assets"]) {
    assert.match(job(name), /^    if: \$\{\{ !cancelled\(\) && /m, `${name} must gate with !cancelled()`);
  }
  assert.match(job("build-binaries"), /needs\.go-release\.result == 'success'/);
  assert.match(job("release-assets"), /needs\.build-binaries\.result == 'success'/);
});

// A release PR opened with the default GITHUB_TOKEN has its pull_request runs
// held for approval, so CI never runs on it and the held runs fail with zero
// jobs once it merges. The release bot must use a GitHub App token, with no
// fallback to GITHUB_TOKEN, and the action that mints it is pinned by sha.
test("release-please opens its PR with a GitHub App token, not GITHUB_TOKEN", () => {
  const r = job("release-please");
  const mint = r.indexOf("uses: actions/create-github-app-token@");
  const rp = r.indexOf("uses: googleapis/release-please-action@");
  assert.ok(mint !== -1, "the app-token step must exist in the release-please job");
  assert.ok(rp !== -1);
  assert.ok(mint < rp, "the token must be minted before release-please runs");
  const mintStep = r.slice(mint, rp);
  assert.match(mintStep, /app-id: \$\{\{ vars\.APP_ID \}\}/);
  assert.match(mintStep, /private-key: \$\{\{ secrets\.APP_PRIVATE_KEY \}\}/);
  assert.match(mintStep + r.slice(0, mint), /^\s+id: app-token$/m);
  assert.match(r.slice(rp), /token: \$\{\{ steps\.app-token\.outputs\.token \}\}/);
  assert.doesNotMatch(r, /GITHUB_TOKEN/, "no GITHUB_TOKEN in the release-please job, so no fallback");
  assert.doesNotMatch(r, /\|\|/, "no `||` fallback expression in the release-please job");
});

test("the app-token action is pinned by a full commit sha", () => {
  assert.match(WORKFLOW, /uses: actions\/create-github-app-token@[0-9a-f]{40}(\s+# v\d+\.\d+\.\d+)?$/m);
  assert.doesNotMatch(WORKFLOW, /create-github-app-token@v/);
});

test("the release-please job needs nothing from GITHUB_TOKEN, so it holds no permissions", () => {
  assert.match(job("release-please"), /^    permissions: \{\}$/m);
});
