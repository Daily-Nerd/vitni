// Guards on .github/workflows/conformance.yml: the gates that keep the vector
// set honest must exist and must be able to fail the job.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as releaseGate from "./release-gate.mjs";
import { jobText, stepNamed, stepsOf } from "./workflow-text.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WORKFLOW = readFileSync(join(ROOT, ".github", "workflows", "conformance.yml"), "utf8");
const CONTRIBUTING = readFileSync(join(ROOT, "CONTRIBUTING.md"), "utf8");

test("the workflow runs the harness self-tests and the tagger tests", () => {
  assert.match(WORKFLOW, /node --test conformance\/\*\.test\.mjs/);
  assert.match(WORKFLOW, /test_profiles\.py/);
});

test("the workflow regenerates every vector from nothing and requires a clean tree", () => {
  assert.match(WORKFLOW, /uses: astral-sh\/setup-uv@/);
  assert.match(WORKFLOW, /rm -f conformance\/vectors\/\*\.json/);
  for (const g of ["_gen.py", "_gen_a2a.py", "_gen_verify.py", "_gen_chain.py", "_gen_batch.py"]) {
    assert.ok(WORKFLOW.includes(g), `${g} is not run by the regeneration gate`);
  }
  assert.match(WORKFLOW, /git status --porcelain conformance\/vectors/);
});

test("the generator dependency pins live in CONTRIBUTING.md and the workflow copies them", () => {
  const pins = (text) => new Set([...text.matchAll(/--with (cryptography|ecdsa)==([0-9][0-9.]*)/g)]
    .map((m) => `${m[1]}==${m[2]}`));
  const owner = pins(CONTRIBUTING);
  assert.equal(owner.size, 2, "exactly one pin per generator dependency (cryptography, ecdsa) in CONTRIBUTING.md");
  assert.deepEqual([...pins(WORKFLOW)].sort(), [...owner].sort(), "the workflow pins differ from CONTRIBUTING.md");
});

// Rules for everything under .github, so a new workflow file cannot miss them.
const GITHUB_DIR = join(ROOT, ".github");
const GITHUB_FILES = readdirSync(GITHUB_DIR, { recursive: true })
  .filter((f) => statSync(join(GITHUB_DIR, f)).isFile())
  .map((f) => [f, readFileSync(join(GITHUB_DIR, f), "utf8")]);

const BANNED = [
  [/continue-on-error/, "no gate can be made non-fatal"],
  [/\|\|\s*(?:true\b|:(?![\w=]))/, "no gate can swallow a failure"],
  [/\bset\b[^\n;&|]*\s\+(?:[a-zA-Z]*e[a-zA-Z]*\b|o\s+errexit)/, "no script can turn off exit on error"],
  [/GO_VERSION/, "the release Go version lives in go/release-toolchain"],
  [/^\s*(?:- )?go-version:/m, "setup-go reads a version file, never a literal version"],
  [/\bgo1\.\d+/, "no literal Go toolchain name"],
  [/\bgo\s+(?:-C\s+\S+\s+)?build\b/, "go/build-release.sh is the only build path"],
  [/-trimpath|-ldflags|-buildvcs|-buildid/, "the build flags live in go/build-release.sh"],
];
const banned = (text) => BANNED.filter(([re]) => re.test(text)).map(([, why]) => why);
// Lines that run `go test` without -count=1. The test cache does not see the vector files.
const cachedGoTests = (text) => text.replace(/\\\n\s*/g, " ").split("\n")
  .filter((l) => /\bgo\s+test\b/.test(l) && !/\s-count=1(\s|$)/.test(l));

test("the .github rules flag each banned shape", () => {
  for (const bad of ["continue-on-error: true", "x || true", "x || :", "x ||:; y", "set +e", "set +ux +e", "set +eu", "set +o errexit",
    "  GO_VERSION: 1", "          go-version: \"1.2\"",
    "GOTOOLCHAIN=go1.99.0", "cd go && go build ./...", "go -C go build .", "X -trimpath"]) {
    assert.notDeepEqual(banned(bad), [], bad);
  }
  assert.deepEqual(banned("go/build-release.sh out\n  go-version-file: go/go.mod\n"), []);
  assert.deepEqual(banned("set -eu\nx || exit 1\nset +x\n"), []);
  assert.deepEqual(cachedGoTests("go test ./..."), ["go test ./..."]);
  assert.deepEqual(cachedGoTests("go test -count=1 ./..."), []);
});

test("nothing under .github breaks a banned rule or runs a cached go test", () => {
  assert.ok(GITHUB_FILES.some(([f]) => f.endsWith("release.yml")), "the loop sees the workflows");
  for (const [file, text] of GITHUB_FILES) {
    assert.deepEqual(banned(text), [], file);
    assert.deepEqual(cachedGoTests(text), [], file);
  }
});

test("no file under .github repeats the pinned Go version", () => {
  const pin = readFileSync(join(ROOT, "go", "release-toolchain"), "utf8").trim();
  for (const [file, text] of GITHUB_FILES) assert.ok(!text.includes(pin), `${file} repeats ${pin}`);
});

test("every setup-go reads the pin file, and only one reads go/go.mod", () => {
  const read = [];
  for (const [file, text] of GITHUB_FILES) {
    const uses = text.match(/uses: actions\/setup-go@/g) ?? [];
    const versionFiles = [...text.matchAll(/^\s*go-version-file: (\S+)$/gm)].map((m) => m[1]);
    assert.equal(versionFiles.length, uses.length, `${file}: every setup-go step names a go-version-file`);
    read.push(...versionFiles);
  }
  assert.deepEqual([...new Set(read)].sort(), ["go/go.mod", "go/release-toolchain"]);
  // the one reader of go.mod is go-minimum, asserted in its own test
  assert.equal(read.filter((f) => f === "go/go.mod").length, 1);
});

test("conformance.yml can only read the repository", () => {
  assert.match(WORKFLOW, /^permissions:\n  contents: read\n(?!  )/m);
  assert.equal(WORKFLOW.match(/permissions:/g).length, 1, "no job widens or repeats it");
});

test("cross-impl builds both targets with the recipe script before the compare", () => {
  const j = jobText(WORKFLOW, "cross-impl");
  const linux = j.indexOf('GOOS=linux GOARCH=amd64 go/build-release.sh "$GITHUB_WORKSPACE/bin/vitni-verify-go"');
  const darwin = j.indexOf('GOOS=darwin GOARCH=arm64 go/build-release.sh "$RUNNER_TEMP/');
  const compare = j.indexOf("node conformance/compare.mjs");
  assert.ok(linux !== -1, "the harness verifier is the linux/amd64 recipe build, at the harness default path");
  assert.ok(darwin !== -1, "darwin/arm64 is compiled");
  assert.ok(linux < compare && darwin < compare);
});

test("cross-impl proves hostile Go settings do not change the bytes", () => {
  const step = stepNamed(jobText(WORKFLOW, "cross-impl"), "Hostile Go settings do not change the bytes");
  for (const setting of ["GOEXPERIMENT: nojsonv2", "GOAMD64: v3", "GOFLAGS: -tags=foo", "GOFIPS140: v1.0.0"]) {
    assert.ok(step.includes(`          ${setting}\n`), setting);
  }
  assert.match(step, /GOOS=linux GOARCH=amd64 go\/build-release\.sh "\$RUNNER_TEMP\/hostile"/);
  assert.match(step, /^\s+cmp "\$GITHUB_WORKSPACE\/bin\/vitni-verify-go" "\$RUNNER_TEMP\/hostile"$/m);
});

test("cross-impl runs the Go tests uncached, with coverage as its own step", () => {
  const j = jobText(WORKFLOW, "cross-impl");
  assert.match(stepNamed(j, "Test Go reference"), /go test -count=1 \.\/\.\.\.$/m);
  assert.match(stepNamed(j, "Go coverage"), /go test -count=1 \.\/\.\.\. -coverpkg=\.\/\.\.\. -coverprofile=coverage\.out -covermode=atomic$/m);
});

test("go-minimum runs the Go tests with the version go.mod declares and nothing newer", () => {
  const j = jobText(WORKFLOW, "go-minimum");
  assert.match(j, /go-version-file: go\/go\.mod$/m);
  assert.match(j, /^      GOTOOLCHAIN: local$/m);
  assert.match(j, /go test -count=1 \.\/\.\.\.$/m);
  assert.doesNotMatch(j, /^    (?:if|needs):/m, "a skipped job would count as success");
});

test("the PR label check counts type labels and fails only on a count other than one", () => {
  const step = stepNamed(readFileSync(join(GITHUB_DIR, "workflows", "pr-validation.yml"), "utf8"), "Check PR Has type:* Label");
  const query = step.match(/--json labels -q '([^']+)'\)"$/m);
  assert.ok(query, "the count comes from the jq query alone");
  const count = (...names) => execFileSync("jq", ["-r", query[1]], {
    input: JSON.stringify({ labels: names.map((name) => ({ name })) }), encoding: "utf8", timeout: 30_000,
  }).trim();
  assert.equal(count(), "0");
  assert.equal(count("status:approved", "type:ci"), "1");
  assert.equal(count("type:ci", "type:docs", "subtype:x"), "2");
});

test("every release target is compiled in cross-impl, and nothing else is", () => {
  const release = readFileSync(join(GITHUB_DIR, "workflows", "release.yml"), "utf8");
  const list = jobText(release, "go-release").match(/echo 'targets=(\[.*\])'$/m);
  assert.ok(list, "the target list of go-release");
  const released = JSON.parse(list[1]).map((t) => `${t.goos}/${t.goarch}`);
  const built = [...jobText(WORKFLOW, "cross-impl").matchAll(/\bGOOS=(\S+) GOARCH=(\S+) go\/build-release\.sh /g)]
    .map((m) => `${m[1]}/${m[2]}`);
  assert.deepEqual([...new Set(built)].sort(), released.sort());
});

test("conformance.yml skips no job or step, except nothing stops the coverage uploads", () => {
  const conditions = stepsOf(WORKFLOW).flatMap((step) => step.split("\n")
    .filter((l) => /^\s*(?:- )?if:/.test(l))
    .map((l) => ({ line: l.trim(), upload: /uses: codecov\/codecov-action@/.test(step) })));
  assert.equal(WORKFLOW.match(/^\s*(?:- )?if:/gm).length, conditions.length, "no condition outside a step");
  for (const c of conditions) {
    assert.deepEqual(c, { line: "if: ${{ !cancelled() }}", upload: true });
  }
});

test("conformance.yml never points the harness at another Go verifier", () => {
  assert.doesNotMatch(WORKFLOW, /GO_VERIFY/);
});

// The lint gates only from inside a required check. The ruleset on main requires
// cross-impl and go-minimum, and a new job would not block a merge.
test("cross-impl ends with the scar lint, pinned by version and date, and the step is nothing but that command", () => {
  const pin = CONTRIBUTING.match(/uvx --exclude-newer (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) --from scar-cli==(\d+\.\d+\.\d+) scar lint/);
  assert.ok(pin, "CONTRIBUTING.md owns the scar-cli pin: one exact version and the date its dependencies are resolved at");
  // Last, so the third-party tool runs after every gate of the job. Whole-step
  // equality: no if, env, shell, working-directory, continue-on-error, `|| true`
  // or extra flag can be added without failing here.
  assert.equal(stepsOf(jobText(WORKFLOW, "cross-impl")).at(-1).trimEnd(),
    `      - name: Scar lint\n        run: uvx --exclude-newer ${pin[1]} --from scar-cli==${pin[2]} scar lint`);
});

// Shapes, compared whole: a new key, filter or block fails however it is spelled.
const CODE = WORKFLOW.split("\n").filter((l) => !/^\s*(#|$)/.test(l)).join("\n") + "\n";

test("cross-impl runs for every pull request and every push to main", () => {
  assert.deepEqual(CODE.match(/^\S.*$/gm), ["name: conformance", "on:", "permissions:", "jobs:"]);
  assert.equal(CODE.match(/^on:\n((?: .*\n)*)/m)[1], "  push:\n    branches: [main]\n  pull_request:\n");
});

test("the cross-impl job has exactly its keys and its environment", () => {
  // A skipped job counts as success, and job settings can redirect uvx or `run`.
  const j = jobText(WORKFLOW, "cross-impl");
  assert.deepEqual(j.match(/^    \S.*$/gm), ["    runs-on: ubuntu-latest", "    timeout-minutes: 15", "    env:", "    steps:"]);
  assert.equal(j.match(/^    env:\n((?:      .*\n)*)/m)[1], "      UV_PYTHON_DOWNLOADS: never\n");
});

test("cross-impl checks out the commit under test, once", () => {
  const j = jobText(WORKFLOW, "cross-impl");
  assert.equal(stepsOf(j)[0].trimEnd(), "      - uses: actions/checkout@v4");
  assert.equal(j.match(/actions\/checkout@/g).length, 1);
});

// Without a limit of its own a job runs for GitHub's default of 360 minutes.
// A job is any key two spaces in under `jobs:`, however its line ends, and its
// limit is the key four spaces in (a step's own timeout does not count).
function jobLimits(workflow) {
  const jobs = workflow.split(/^jobs:.*$/m)[1]?.split(/^(?=\S(?<!#))/m)[0] ?? "";
  return jobs.split(/^(?=  [^\s#])/m).filter((block) => /^  [^\s#]/.test(block)).map((block) => ({
    job: block.match(/^  ([^:\n]+):/)?.[1],
    minutes: Number(block.match(/^    timeout-minutes: (\d+)\s*$/m)?.[1] ?? NaN),
  }));
}
const bounded = ({ minutes }) => minutes >= 1 && minutes <= 30;

test("the job limit check sees a job without one", () => {
  const synthetic = [
    "on:", "  push:", "jobs:",
    "  has-one:", "    timeout-minutes: 5",
    "# a comment at the margin", "",
    "  has-none: # trailing comment", "    steps:", "      - run: x", "        timeout-minutes: 5",
    "  too-long:", "    timeout-minutes: 360", "",
  ].join("\n");
  assert.deepEqual(jobLimits(synthetic).map((j) => j.job), ["has-one", "has-none", "too-long"]);
  assert.deepEqual(jobLimits(synthetic).filter((j) => !bounded(j)).map((j) => j.job), ["has-none", "too-long"]);
});

test("every job of every workflow has a time limit of at most 30 minutes", () => {
  const workflows = GITHUB_FILES.filter(([f]) => /^workflows[\\/].*\.ya?ml$/.test(f));
  const counts = Object.fromEntries(workflows.map(([f, text]) => [f.slice("workflows/".length), jobLimits(text).length]));
  assert.deepEqual(counts, { "conformance.yml": 2, "go-vuln.yml": 2, "pr-validation.yml": 1, "release.yml": 9 });
  for (const [file, text] of workflows) {
    assert.deepEqual(jobLimits(text).filter((j) => !bounded(j)), [], file);
  }
});

test("the release gate job outlives the gate's own deadline, so the gate says why it stopped", () => {
  const release = readFileSync(join(GITHUB_DIR, "workflows", "release.yml"), "utf8");
  const gate = jobLimits(release).find((j) => j.job === "gate");
  assert.equal(typeof releaseGate.DEADLINE_MS, "number", "release-gate.mjs exports its deadline");
  assert.ok(gate.minutes * 60_000 > releaseGate.DEADLINE_MS, `gate has ${gate.minutes} minutes`);
});
