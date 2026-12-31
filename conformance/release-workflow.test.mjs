// Guards on the binary-release jobs of .github/workflows/release.yml: the
// build must stay reproducible and checked, assets must never be silently
// overwritten, and permissions must stay scoped per job. Text-level on
// purpose: these are the properties that must survive an edit.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { jobText, permissionsOf, runScript, stepNamed, stepsOf } from "./workflow-text.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WORKFLOW = readFileSync(join(ROOT, ".github", "workflows", "release.yml"), "utf8");

const job = (name) => jobText(WORKFLOW, name);
const JOB_NAMES = [...WORKFLOW.split(/^jobs:$/m)[1].matchAll(/^  ([a-z][a-z0-9-]*):$/gm)].map((m) => m[1]);
const needsOf = (name) => {
  const m = job(name).match(/^    needs: (?:\[(.*)\]|(\S+))$/m);
  return m ? (m[1] ?? m[2]).split(/,\s*/) : [];
};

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
    const run = () => spawnSync("bash", ["-e", "-c", script], { cwd: dir, encoding: "utf8", env: { PATH: process.env.PATH, TAG: "go/v0.0.1" }, timeout: 30_000 });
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

// Run one step's script as the runner would (bash -e) in an empty directory
// prepared by `setup`, then hand the result to `check`.
function runStep(jobName, stepName, { setup = () => {}, env = {} }, check) {
  const dir = mkdtempSync(join(tmpdir(), "vitni-step-"));
  try {
    setup(dir);
    const res = spawnSync("bash", ["-e", "-c", runScript(stepNamed(job(jobName), stepName))], {
      cwd: dir, encoding: "utf8", env: { PATH: `${dir}:${process.env.PATH}`, ...env }, timeout: 30_000,
    });
    check(res, dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const executable = (path, text) => {
  writeFileSync(path, text);
  chmodSync(path, 0o755);
};

// A fake gh: `api` answers with `api.out` and `api.status`, `release view`
// prints the current notes, `release edit` leaves a mark.
const GO_SHA = "c".repeat(40);
const notesStep = (api, check) => runStep("release-assets", "Add verification instructions to the release notes", {
  env: { TAG: "go/v0.0.1", GH_REPO: "o/r", GO_SHA },
  setup: (dir) => {
    writeFileSync(join(dir, "api.out"), api.out);
    executable(join(dir, "gh"), `#!/bin/sh
case "$1 $2" in
  "api repos/o/r/contents/go/release-toolchain?ref=${GO_SHA}")
    [ "$3 $4" = "-H Accept: application/vnd.github.raw" ] || exit 64
    cat api.out; exit ${api.status} ;;
  "release view") echo "Existing notes." ;;
  "release edit") : > edited ;;
  *) exit 64 ;;
esac
`);
  },
}, check);

test("the release notes name the Go version the tag pins", () => {
  notesStep({ out: "9.8.7\n", status: 0 }, (res, dir) => {
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const notes = readFileSync(join(dir, "notes.md"), "utf8");
    assert.match(notes, /go\/build-release\.sh and Go 9\.8\.7 \(go\/release-toolchain\)/);
    assert.match(notes, /^Existing notes\.$/m);
    assert.ok(existsSync(join(dir, "edited")));
  });
});

test("the release notes read the pin at the commit the gate judged", () => {
  const step = stepNamed(job("release-assets"), "Add verification instructions to the release notes");
  assert.match(step, /^          GO_SHA: \$\{\{ needs\.gate\.outputs\.go_sha \}\}$/m);
});

// An attestation names the commit the run started from, which on a dispatch is
// not the tagged one.
test("the release notes do not claim the provenance names the tagged commit", () => {
  notesStep({ out: "9.8.7\n", status: 0 }, (res, dir) => {
    const notes = readFileSync(join(dir, "notes.md"), "utf8");
    assert.ok(notes.includes("Or verify the build provenance, which shows the file was built by this repository's release workflow. The commit it names is the one the workflow run started from. For binaries attached later by hand that is not the tagged commit; rebuild with the script above to check the file against the tag.\n"), notes);
    assert.doesNotMatch(notes, /from the tagged commit/);
  });
});

test("a missing or malformed pin fails the notes step and writes no notes", () => {
  const bad = [
    { out: "", status: 0 },
    { out: "go9.8.7\n", status: 0 },
    { out: "9.8\n", status: 0 },
    { out: "9.8.7\n1.2.3\n", status: 0 },
    { out: '{"message":"Not Found","status":"404"}', status: 1 },
    { out: "9.8.7\n", status: 1 },
  ];
  for (const api of bad) {
    notesStep(api, (res, dir) => {
      assert.equal(res.status, 1, JSON.stringify(api));
      assert.match(res.stdout, /::error::.*go\/release-toolchain/, JSON.stringify(api));
      assert.ok(!existsSync(join(dir, "notes.md")) && !existsSync(join(dir, "edited")), JSON.stringify(api));
    });
  }
});

// The fake recipe writes `bytes` (shell text) into the output path it is given.
const buildStep = (bytes, check) => runStep("build-binaries", "Build twice and require identical bytes", {
  env: { VERSION: "0.0.1", GOOS: "linux", GOARCH: "amd64", RUNNER_TEMP: "tmp", GITHUB_WORKSPACE: ".", GITHUB_ENV: "github_env" },
  setup: (dir) => {
    mkdirSync(join(dir, "go"));
    executable(join(dir, "go", "build-release.sh"), `#!/bin/sh
echo x >> calls
mkdir -p "$(dirname "$1")"
${bytes} > "$1"
`);
  },
}, check);

test("two builds with different bytes fail the build job", () => {
  buildStep("wc -l < calls", (res, dir) => {
    assert.equal(res.status, 1, res.stdout + res.stderr);
    assert.match(res.stdout, /::error::.*differ/);
    assert.ok(!existsSync(join(dir, "dist", "vitni-verify_0.0.1_linux_amd64")));
  });
  buildStep("echo same", (res) => assert.equal(res.status, 0, res.stdout + res.stderr));
});

// One source of truth: every job below the gate that checks out, checks out
// the commit the gate judged. release-complete is the exception, it only runs
// the workflow's own script and publishes nothing.
test("every job that publishes checks out the commit the gate judged", () => {
  const want = { "publish-npm": "npm_sha", "tag-go": "go_sha", "build-binaries": "go_sha" };
  const seen = {};
  for (const name of JOB_NAMES.filter((n) => n !== "gate" && n !== "release-complete")) {
    for (const step of stepsOf(job(name)).filter((s) => s.includes("actions/checkout@"))) {
      const ref = step.match(/^          ref: \$\{\{ needs\.gate\.outputs\.(\w+) \}\}$/m);
      assert.ok(ref, `${name} checks out something else than the gate's commit`);
      assert.ok(needsOf(name).includes("gate"), `${name} needs gate`);
      seen[name] = ref[1];
    }
  }
  assert.deepEqual(seen, want);
  assert.doesNotMatch(WORKFLOW, /GITHUB_SHA|github\.sha|github\.ref\b/, "no job picks its own commit");
});

test("tag-go tags the commit the gate judged", () => {
  const dir = mkdtempSync(join(tmpdir(), "vitni-tag-"));
  try {
    for (const tool of ["git", "gh"]) executable(join(dir, tool), `#!/bin/sh\necho "${tool} $*" >> calls\n`);
    mkdirSync(join(dir, "ts"));
    writeFileSync(join(dir, "ts", "package.json"), '{"version":"1.2.3"}');
    const step = stepNamed(job("tag-go"), "Tag and release the Go module");
    assert.match(step, /^          GO_SHA: \$\{\{ needs\.gate\.outputs\.go_sha \}\}$/m);
    const res = spawnSync("bash", ["-e", "-c", runScript(step)], {
      cwd: dir, encoding: "utf8", timeout: 30_000,
      env: { PATH: `${dir}:${process.env.PATH}`, GO_SHA: "c".repeat(40), GITHUB_SHA: "d".repeat(40), GITHUB_OUTPUT: "output" },
    });
    assert.equal(res.status, 0, res.stdout + res.stderr);
    assert.match(readFileSync(join(dir, "calls"), "utf8"), new RegExp(`^git tag go/v1\\.2\\.3 ${"c".repeat(40)}$`, "m"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("no asset is overwritten", () => {
  assert.doesNotMatch(WORKFLOW, /--clobber/);
});

test("the gate and the completion job hold exactly the permissions they use", () => {
  assert.deepEqual(permissionsOf(job("gate")), { contents: "read", actions: "read" });
  assert.deepEqual(permissionsOf(job("release-complete")), { contents: "read" });
  assert.deepEqual(permissionsOf(job("publish-npm")), { contents: "read", "id-token": "write" });
  assert.deepEqual(permissionsOf(job("tag-go")), { contents: "write" });
  assert.equal(WORKFLOW.match(/actions: read/g)?.length, 1);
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
  assert.match(job("dispatch-inputs"), /exit 1/);
});

test("the release workflow carries no em-dash", () => {
  assert.ok(!WORKFLOW.includes(String.fromCharCode(0x2014)));
});

test("the gate runs the script with the release sha and both inputs", () => {
  const g = job("gate");
  assert.match(job("release-please"), /^      sha: \$\{\{ steps\.rp\.outputs\.sha \}\}$/m);
  const step = stepNamed(g, "Require a passing conformance run on the release commit");
  for (const line of [
    "id: judge",
    "GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
    "EVENT: ${{ github.event_name }}",
    "RELEASE_SHA: ${{ needs.release-please.outputs.sha }}",
    "PUBLISH_REF: ${{ github.event.inputs.publish_ref }}",
    "GO_TAG: ${{ github.event.inputs.go_tag }}",
    "run: node conformance/release-gate.mjs gate",
  ]) assert.ok(step.split("\n").some((l) => l.trim() === line), line);
  for (const sha of ["npm_sha", "go_sha"]) assert.match(g, new RegExp(`^      ${sha}: \\$\\{\\{ steps\\.judge\\.outputs\\.${sha} \\}\\}$`, "m"));
});

// The judge is the workflow's own copy of the script. A `with:` on the checkout
// of a job that runs it could take it from the very tag being judged.
test("jobs that run the release gate script check out the workflow's commit and nothing else", () => {
  const judges = JOB_NAMES.filter((name) => job(name).includes("release-gate.mjs"));
  assert.deepEqual(judges, ["gate", "release-complete"]);
  for (const name of judges) {
    const checkouts = stepsOf(job(name)).filter((s) => s.includes("actions/checkout@"));
    assert.deepEqual(checkouts.map((s) => s.trim()), ["- uses: actions/checkout@v4"], name);
  }
});

test("no step is conditional: a skipped step leaves its job green", () => {
  assert.doesNotMatch(WORKFLOW, /^(?:      - |        )if:/m);
});

test("no concurrency group can cancel a release halfway", () => {
  assert.doesNotMatch(WORKFLOW, /^\s*concurrency:/m);
});

test("release-complete needs every other job and judges their results", () => {
  assert.deepEqual(needsOf("release-complete").sort(), JOB_NAMES.filter((n) => n !== "release-complete").sort());
  assert.equal(JOB_NAMES.at(-1), "release-complete");
  const step = stepNamed(job("release-complete"), "Everything this run was asked to publish is published");
  for (const line of [
    "NEEDS: ${{ toJSON(needs) }}",
    "EVENT: ${{ github.event_name }}",
    "PUBLISH_REF: ${{ github.event.inputs.publish_ref }}",
    "GO_TAG: ${{ github.event.inputs.go_tag }}",
    "run: node conformance/release-gate.mjs complete",
  ]) assert.ok(step.split("\n").some((l) => l.trim() === line), line);
});

test("release-please refreshes an open release PR when main moves", () => {
  assert.equal(JSON.parse(readFileSync(join(ROOT, "release-please-config.json"), "utf8"))["always-update"], true);
});

// The gate reads the push run of conformance.yml on main. A job-level
// condition there would let a run succeed with that job skipped.
test("conformance.yml exists, runs on push to main and skips no job", () => {
  const ci = readFileSync(join(ROOT, ".github", "workflows", "conformance.yml"), "utf8");
  assert.match(ci, /^on:\n  push:\n    branches: \[main\]\n/m);
  assert.doesNotMatch(ci, /^    if:/m);
});

// A job with no `if:` runs only when every ANCESTOR succeeded, not just its
// direct needs. On a go_tag dispatch release-please and tag-go are skipped,
// so a plain job below them is skipped too and the run still ends green.
// Every job says here what it waits for, so a new job cannot be added without
// a line. `always()` is out because it also runs after a cancel.
const CONDITIONS = {
  "dispatch-inputs": "${{ github.event_name == 'workflow_dispatch' }}",
  "release-please": "github.event_name == 'push'",
  "gate": "${{ !cancelled() && ((needs.release-please.result == 'success' && needs.release-please.outputs.releases_created == 'true') || github.event_name == 'workflow_dispatch') }}",
  "publish-npm": "${{ !cancelled() && needs.gate.result == 'success' && needs.gate.outputs.npm_sha != '' }}",
  "tag-go": "${{ !cancelled() && needs.gate.result == 'success' && needs.gate.outputs.go_sha != '' && github.event_name == 'push' }}",
  "go-release": "${{ !cancelled() && needs.gate.result == 'success' && needs.gate.outputs.go_sha != '' && (needs.tag-go.result == 'success' || (github.event_name == 'workflow_dispatch' && github.event.inputs.go_tag != '')) }}",
  "build-binaries": "${{ !cancelled() && needs.gate.result == 'success' && needs.gate.outputs.go_sha != '' && needs.go-release.result == 'success' }}",
  "release-assets": "${{ !cancelled() && needs.gate.result == 'success' && needs.gate.outputs.go_sha != '' && needs.go-release.result == 'success' && needs.build-binaries.result == 'success' }}",
  "release-complete": "${{ !cancelled() }}",
};
const NEEDS = {
  "dispatch-inputs": [],
  "release-please": [],
  "gate": ["release-please"],
  "publish-npm": ["gate"],
  "tag-go": ["gate"],
  "go-release": ["gate", "tag-go"],
  "build-binaries": ["gate", "go-release"],
  "release-assets": ["gate", "go-release", "build-binaries"],
};

test("each job states what it waits for", () => {
  assert.doesNotMatch(WORKFLOW, /always\(\)/);
  assert.deepEqual(JOB_NAMES.slice().sort(), Object.keys(CONDITIONS).sort(), "every job has a line here");
  for (const name of JOB_NAMES) {
    assert.equal(job(name).match(/^    if: (.*)$/m)?.[1], CONDITIONS[name], name);
    if (name in NEEDS) assert.deepEqual(needsOf(name).sort(), NEEDS[name].slice().sort(), name);
    if (needsOf(name).length) assert.match(CONDITIONS[name], /^\$\{\{ !cancelled\(\)/, name);
  }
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
