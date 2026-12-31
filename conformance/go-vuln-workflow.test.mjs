// Guards on .github/workflows/go-vuln.yml: when it runs, what each job may do,
// and how the scan's result reaches the job that writes the tracking issue.
// What the script decides is in go-vuln.test.mjs. Text-level on purpose: these
// are the properties that must survive an edit.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { jobText, permissionsOf, stepNamed, stepsOf } from "./workflow-text.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WORKFLOW = readFileSync(join(ROOT, ".github", "workflows", "go-vuln.yml"), "utf8")
  .split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
const ON = WORKFLOW.match(/^on:\n((?:(?:  .*)?\n)+)/m)?.[1] ?? "";
const job = (name) => jobText(WORKFLOW, name);
const conditions = (text) => text.split("\n").filter((l) => /^\s*(?:- )?if:/.test(l)).map((l) => l.trim());
const index = (steps, step) => steps.indexOf(step);

test("it runs daily, on demand and on pull requests that touch the pin or the scan, and on nothing else", () => {
  assert.deepEqual([...ON.matchAll(/^  ([a-z_]+):/gm)].map((m) => m[1]), ["schedule", "workflow_dispatch", "pull_request"]);
  assert.match(ON, /^  schedule:\n    - cron: "\d{1,2} \d{1,2} \* \* \*"$/m);
  const paths = [...ON.split("  pull_request:\n")[1].matchAll(/^      - "(.+)"$/gm)].map((m) => m[1]);
  assert.deepEqual(paths, [
    "go/release-toolchain",
    ".github/workflows/go-vuln.yml",
    "conformance/go-vuln.mjs",
    "conformance/go-vuln.test.mjs",
    "conformance/go-vuln-workflow.test.mjs",
    "conformance/test-fixtures/go-vuln/**",
  ]);
  for (const path of paths) assert.ok(existsSync(join(ROOT, path.replace("/**", ""))), path);
});

test("there are two jobs and only report may write, and only issues", () => {
  assert.deepEqual([...WORKFLOW.split(/^jobs:$/m)[1].matchAll(/^  ([a-z][a-z0-9-]*):$/gm)].map((m) => m[1]), ["scan", "report"]);
  assert.match(WORKFLOW, /^permissions:\n  contents: read\n(?!  )/m);
  assert.deepEqual(permissionsOf(job("scan")), { contents: "read" });
  assert.deepEqual(permissionsOf(job("report")), { contents: "read", issues: "write" });
  assert.equal(WORKFLOW.match(/: write$/gm).length, 1);
});

test("report never runs on a pull request, off main or on a re-run, and runs even when the scan failed", () => {
  const report = job("report");
  assert.match(report, /^    needs: scan$/m);
  assert.deepEqual(conditions(report), ["if: ${{ !cancelled() && github.event_name != 'pull_request' && github.ref == 'refs/heads/main' && github.run_attempt == 1 }}"]);
});

test("report runs the script from main and nothing from a third party", () => {
  const report = job("report");
  const used = [...report.matchAll(/uses: (\S+)/g)].map((m) => m[1]);
  assert.deepEqual(used, ["actions/checkout@v4", "actions/download-artifact@v8"]);
  assert.doesNotMatch(report, /^\s+ref:/m, "the checkout takes the commit of the run, which is on main");
  assert.deepEqual([...report.matchAll(/^\s+run: (.*)$/gm)].map((m) => m[1]), ["node conformance/go-vuln.mjs report"]);
});

test("the scan job is never skipped", () => {
  assert.doesNotMatch(job("scan"), /^    (?:if|needs):/m);
});

test("the scan installs the pinned govulncheck with the pinned Go and sees every tag", () => {
  const scan = job("scan");
  assert.match(scan, /uses: actions\/checkout@v4\n        with:\n          fetch-depth: 0\n/);
  assert.match(scan, /uses: actions\/setup-go@v5\n        with:\n          go-version-file: go\/release-toolchain\n/);
  const steps = stepsOf(scan);
  const install = stepNamed(scan, "Install govulncheck (pinned)");
  assert.match(install, /run: go install golang\.org\/x\/vuln\/cmd\/govulncheck@v1\.11\.0$/m);
  const run = stepNamed(scan, "Scan the release toolchain and the published binary");
  assert.match(run, /run: node conformance\/go-vuln\.mjs scan$/m);
  assert.match(run, /EVENT: \$\{\{ github\.event_name \}\}$/m, "a pull request judges the tree only");
  assert.match(run, /GH_TOKEN: \$\{\{ secrets\.GITHUB_TOKEN \}\}$/m);
  assert.ok(index(steps, install) < index(steps, run));
});

test("the result is handed to report also after a failed scan, under one name", () => {
  const upload = stepNamed(job("scan"), "Hand the result to the report job");
  const steps = stepsOf(job("scan"));
  assert.ok(index(steps, upload) > index(steps, stepNamed(job("scan"), "Scan the release toolchain and the published binary")));
  assert.deepEqual(conditions(job("scan")), ["if: ${{ !cancelled() }}"]);
  assert.deepEqual(conditions(upload), ["if: ${{ !cancelled() }}"]);
  assert.match(upload, /uses: actions\/upload-artifact@v7\n/);
  assert.match(upload, /^          name: go-vuln-report\n          path: go-vuln\.json\n          if-no-files-found: error$/m);
  assert.match(readFileSync(join(ROOT, "conformance", "go-vuln.mjs"), "utf8"), /const RESULT = "go-vuln\.json";/);
});

// The artifact comes from the job that runs third-party code. Unpacked over the
// checkout it could replace the script that holds the write token.
test("the artifact is unpacked outside the checkout and read from there", () => {
  const download = stepNamed(job("report"), "Take the result of the scan");
  assert.equal(download.trimEnd(), [
    "      - name: Take the result of the scan",
    "        uses: actions/download-artifact@v8",
    "        with:",
    "          name: go-vuln-report",
    "          path: ${{ runner.temp }}/go-vuln",
  ].join("\n"));
  const step = stepNamed(job("report"), "Keep the tracking issue up to date");
  assert.match(step, /^          RESULT_FILE: \$\{\{ runner\.temp \}\}\/go-vuln\/go-vuln\.json$/m);
});

test("neither job can hang for hours", () => {
  for (const name of ["scan", "report"]) assert.match(job(name), /^    timeout-minutes: 20$/m, name);
});

test("a local run leaves nothing to commit", () => {
  assert.match(readFileSync(join(ROOT, ".gitignore"), "utf8"), /^go-vuln\.json$/m);
});

test("report is told the assignee and its own run", () => {
  const step = stepNamed(job("report"), "Keep the tracking issue up to date");
  assert.match(step, /^          ASSIGNEE: Kibukx$/m);
  assert.match(step, /RUN_URL: \$\{\{ github\.server_url \}\}\/\$\{\{ github\.repository \}\}\/actions\/runs\/\$\{\{ github\.run_id \}\}$/m);
  assert.match(step, /GH_TOKEN: \$\{\{ secrets\.GITHUB_TOKEN \}\}$/m);
});

test("two runs cannot write the issue at once", () => {
  assert.match(job("report"), /^    concurrency: go-vuln-report$/m);
});
