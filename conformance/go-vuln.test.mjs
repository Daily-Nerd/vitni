// Behaviour of conformance/go-vuln.mjs, the daily scan for known
// vulnerabilities (`scan`) and its tracking issue (`report`). govulncheck, go,
// git, gh and the GitHub API are fakes: nothing here calls the network. The
// govulncheck output is trimmed from real runs of v1.11.0 on this source:
// affected.json with the toolchain that has one reachable advisory and five
// unreachable ones, clean.json with the one that has none.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { judge, parseStream, publishedRelease, report, scan } from "./go-vuln.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const SCRIPT = join(HERE, "go-vuln.mjs");
const fixture = (name) => readFileSync(join(HERE, "test-fixtures", "go-vuln", `${name}.json`), "utf8");
const toolchainOf = (text) => text.match(/"go_version": "go([0-9.]+)"/)[1];
const AFFECTED = fixture("affected");
const CLEAN = fixture("clean");
const BAD = toolchainOf(AFFECTED);
const GOOD = toolchainOf(CLEAN);
const PIN = readFileSync(join(ROOT, "go", "release-toolchain"), "utf8").trim();
const REACHED = "GO-2026-7038";
const UNREACHED = ["GO-2026-7037", "GO-2026-7039", "GO-2026-7049", "GO-2026-7051", "GO-2026-7052"];

// The fixture as another toolchain would have printed it. `edit` may drop a
// message (return undefined) or change it.
const printed = (text, toolchain, edit = (m) => m) => parseStream(text)
  .map((m) => {
    if (m.config) return { config: { ...m.config, go_version: `go${toolchain}` } };
    return m;
  })
  .map(edit).filter(Boolean).map((m) => JSON.stringify(m, null, 2)).join("\n");
const out = (stdout, fields = {}) => ({ status: 0, stdout, stderr: "", ...fields });
const config = (change) => (m) => (m.config ? { config: { ...m.config, ...change } } : m);

test("the fixtures are real output with one reachable and five unreachable advisories, and none", () => {
  assert.deepEqual(judge(out(AFFECTED), BAD).advisories, [
    { id: "GO-2026-7037", reachable: false },
    { id: REACHED, reachable: true },
    { id: "GO-2026-7039", reachable: false },
    { id: "GO-2026-7049", reachable: false },
    { id: "GO-2026-7051", reachable: false },
    { id: "GO-2026-7052", reachable: false },
  ]);
  assert.deepEqual(judge(out(CLEAN), GOOD).advisories, []);
  assert.equal(judge(out(CLEAN), GOOD).db_last_modified, "2026-12-16T21:59:06Z");
});

test("findings without a called function do not make an advisory reachable", () => {
  const text = printed(AFFECTED, BAD, (m) => (m.finding?.trace[0].function ? undefined : m));
  const seen = judge(out(text), BAD).advisories;
  assert.equal(seen.length, 6);
  assert.ok(seen.every((a) => !a.reachable));
});

test("one called function among several findings makes the advisory reachable, in any order", () => {
  const messages = parseStream(AFFECTED);
  const reversed = [...messages.filter((m) => !m.finding), ...messages.filter((m) => m.finding).reverse()];
  const text = reversed.map((m) => JSON.stringify(m)).join("\n");
  assert.deepEqual(judge(out(text), BAD).advisories.filter((a) => a.reachable), [{ id: REACHED, reachable: true }]);
});

test("a stream that is not whole JSON objects is refused", () => {
  assert.deepEqual(parseStream('{"a":"}{\\""}\n{"b":{}}\n'), [{ a: '}{"' }, { b: {} }]);
  for (const text of ['{"a":1}\n{"b":', '{"a":1} trailing', "govulncheck: no", "[1]"]) {
    assert.throws(() => parseStream(text), /not a stream of JSON objects/, text);
  }
});

for (const [name, result, toolchain, message] of [
  ["a non-zero exit, whatever it printed", out(CLEAN, { status: 1, stderr: "loading packages failed" }), GOOD, /exit(ed)? 1.*loading packages failed/],
  ["no exit status", out(CLEAN, { status: null, stderr: "killed" }), GOOD, /exit/],
  ["another Go version", out(CLEAN), BAD, /go_version/],
  ["binary mode", out(printed(CLEAN, GOOD, config({ scan_mode: "binary" }))), GOOD, /scan_mode/],
  ["package level", out(printed(CLEAN, GOOD, config({ scan_level: "package" }))), GOOD, /scan_level/],
  ["another database", out(printed(CLEAN, GOOD, config({ db: "https://vuln.example.test" }))), GOOD, /db/],
  ["an empty database", out(printed(CLEAN, GOOD, (m) => (m.osv ? undefined : m))), GOOD, /no advisory.*database/i],
  ["no SBOM", out(printed(CLEAN, GOOD, (m) => (m.SBOM ? undefined : m))), GOOD, /SBOM/],
  ["no config", out(printed(CLEAN, GOOD, (m) => (m.config ? undefined : m))), GOOD, /config/],
  ["no output", out(""), GOOD, /config/],
  ["a malformed advisory id", out(printed(AFFECTED, BAD, (m) => (m.finding ? { finding: { ...m.finding, osv: "GO-1 -->" } } : m))), BAD, /advisory id/],
  ["a finding without a trace", out(printed(AFFECTED, BAD, (m) => (m.finding ? { finding: { osv: REACHED } } : m))), BAD, /trace/],
]) {
  test(`the scan does not count with ${name}`, () => {
    assert.throws(() => judge(result, toolchain), message);
  });
}

const release = (tag, assets, fields = {}) => ({ tag_name: tag, draft: false, assets: assets.map((name) => ({ name })), ...fields });
const linux = (version) => `vitni-verify_${version}_linux_amd64`;
const darwin = (version) => `vitni-verify_${version}_darwin_arm64`;

test("the published subject is the highest go/v release that has a linux/amd64 asset", () => {
  const releases = [
    release("v9.9.9", [linux("9.9.9")]),
    release("go/v0.9.0", [linux("0.9.0")]),
    release("go/v0.10.0", [darwin("0.10.0"), linux("0.10.0")]),
    release("go/v0.10.1", [darwin("0.10.1"), "SHA256SUMS"]),
    release("go/v0.11.0", [linux("0.11.0")], { draft: true }),
    release("go/v0.12.0-rc.1", [linux("0.12.0-rc.1")]),
    release("go/v1.0.0", [linux("0.9.0")]),
    release("go/v0.2.0", [linux("0.2.0")]),
  ];
  assert.deepEqual(publishedRelease(releases), { tag: "go/v0.10.0", asset: linux("0.10.0") });
});

test("with no release that has the asset, or no release at all, the scan fails", () => {
  for (const releases of [[], [release("go/v0.7.0", [darwin("0.7.0")])], [release("v0.7.0", [linux("0.7.0")])]]) {
    assert.throws(() => publishedRelease(releases), /no go\/v\* release has a linux\/amd64 asset/);
  }
});

const RELEASES = "repos/o/r/releases?per_page=100&page=1";
const TAGGED = "go/v0.7.3";

// A runner that answers like go, govulncheck, git, tar and gh would. `outputs`
// holds what govulncheck prints per subject.
function machine({ tree = out(printed(CLEAN, PIN)), published = out(printed(CLEAN, GOOD)), built = GOOD, releases = [release(TAGGED, [linux("0.7.3")])], fail = {} } = {}) {
  const calls = [];
  const logs = [];
  return {
    calls, logs,
    io: {
      api: async (method, path) => {
        calls.push({ cmd: "api", args: [method, path] });
        assert.equal(method, "GET");
        assert.equal(path, RELEASES);
        return releases;
      },
      run: (cmd, args, opts = {}) => {
        calls.push({ cmd, args, ...opts });
        if (fail[cmd]) return fail[cmd];
        if (cmd === "go" && args[0] === "env") return out(`/sdk/${opts.env.GOTOOLCHAIN}\n`);
        if (cmd === "go" && args[0] === "version") return out(`${args[1]}: go${built}\n`);
        if (cmd === "govulncheck") return opts.cwd === join(ROOT, "go") ? tree : published;
        return out("");
      },
      log: (line) => logs.push(line),
    },
  };
}
const ENV = { EVENT: "schedule", GITHUB_REPOSITORY: "o/r", PATH: "/usr/bin", HOME: "/h" };
const vulnRuns = (m) => m.calls.filter((c) => c.cmd === "govulncheck");

test("a scan judges the tree with its pin and the published release with the Go read from its asset", async () => {
  const m = machine();
  const result = await scan(ENV, m.io);
  assert.deepEqual(result, {
    subjects: {
      tree: { toolchain: PIN, db_last_modified: "2026-12-16T21:59:06Z", advisories: [] },
      published: { tag: TAGGED, toolchain: GOOD, db_last_modified: "2026-12-16T21:59:06Z", advisories: [] },
    },
  });
  const [tree, published] = vulnRuns(m);
  assert.equal(vulnRuns(m).length, 2);
  assert.equal(tree.cwd, join(ROOT, "go"));
  assert.notEqual(published.cwd, tree.cwd);
  assert.deepEqual(tree.args, ["-format", "json", "./cmd/vitni-verify"]);
  assert.deepEqual(published.args, tree.args);
  const download = m.calls.find((c) => c.cmd === "gh");
  assert.deepEqual(download.args.slice(0, 7), ["release", "download", TAGGED, "--repo", "o/r", "--pattern", linux("0.7.3")]);
  const archive = m.calls.find((c) => c.cmd === "git");
  assert.equal(archive.args[0], "archive");
  assert.ok(archive.args.includes(`refs/tags/${TAGGED}`), "the source is the tag's, never a branch");
  assert.ok(m.logs.some((l) => l.includes(`go${GOOD}`) && l.includes(TAGGED)), m.logs.join("\n"));
});

test("each subject runs with its own toolchain first on PATH, for the released target, without ambient Go settings", async () => {
  const m = machine({ tree: out(printed(CLEAN, PIN)), built: BAD, published: out(AFFECTED) });
  await scan({ ...ENV, GOFLAGS: "-tags=x", GOEXPERIMENT: "nojsonv2", GOTOOLCHAIN: "local", CGO_CFLAGS: "-x", HTTPS_PROXY: "p", GOMODCACHE: "/m" }, m.io);
  const [tree, published] = vulnRuns(m);
  assert.equal(tree.env.PATH, `/sdk/go${PIN}/bin:/usr/bin`);
  assert.equal(published.env.PATH, `/sdk/go${BAD}/bin:/usr/bin`);
  for (const { env } of [tree, published]) {
    assert.deepEqual(Object.keys(env).filter((k) => /^(C?GO)/.test(k)).sort(),
      ["CGO_ENABLED", "GOARCH", "GOENV", "GOFLAGS", "GOMODCACHE", "GOOS", "GOTOOLCHAIN", "GOWORK"]);
    assert.deepEqual([env.GOOS, env.GOARCH, env.CGO_ENABLED, env.GOTOOLCHAIN, env.GOENV, env.GOWORK, env.GOFLAGS, env.HTTPS_PROXY],
      ["linux", "amd64", "0", "local", "off", "off", "", "p"]);
  }
});

test("an advisory reachable in one subject only is recorded for that subject only", async () => {
  const m = machine({ built: BAD, published: out(AFFECTED) });
  const { subjects } = await scan(ENV, m.io);
  assert.deepEqual(subjects.tree.advisories, []);
  assert.deepEqual(subjects.published.advisories.filter((a) => a.reachable).map((a) => a.id), [REACHED]);
  assert.deepEqual(subjects.published.advisories.filter((a) => !a.reachable).map((a) => a.id), UNREACHED);
  assert.ok(m.logs.some((l) => l.includes(REACHED) && /\breachable\b/.test(l) && !/not reachable/.test(l)));
  assert.ok(m.logs.some((l) => l.includes(UNREACHED[0]) && /not reachable/.test(l)));
});

test("a pull request run judges the tree only and reads no release", async () => {
  const m = machine();
  const { subjects } = await scan({ ...ENV, EVENT: "pull_request" }, m.io);
  assert.deepEqual(Object.keys(subjects), ["tree"]);
  assert.equal(vulnRuns(m).length, 1);
  assert.ok(!m.calls.some((c) => ["api", "gh", "git"].includes(c.cmd)));
});

for (const [name, broken, message] of [
  ["the tree scan does not count", { tree: out("", { status: 1, stderr: "boom" }) }, /tree.*boom/],
  ["the published scan does not count", { published: out("", { status: 1, stderr: "boom" }) }, /published.*boom/],
  ["the published scan ran on another Go than its asset", { built: BAD }, /published.*go_version/],
  ["the asset names no Go version", { built: "devel" }, /Go version/],
  ["the toolchain cannot be fetched", { fail: { go: out("", { status: 1, stderr: "no such toolchain" }) } }, /no such toolchain/],
  ["the asset cannot be downloaded", { fail: { gh: out("", { status: 1, stderr: "not found" }) } }, /not found/],
  ["the tag's source cannot be read", { fail: { git: out("", { status: 128, stderr: "bad revision" }) } }, /bad revision.*fetch-depth/],
  ["no release has the asset", { releases: [] }, /linux\/amd64 asset/],
]) {
  test(`the scan throws when ${name}`, async () => {
    await assert.rejects(scan(ENV, machine(broken).io), message);
  });
}

// The script itself, with fake `go` and `govulncheck` executables, through a
// symlink so a guard that compares plain paths would exit 0 having done nothing.
function cli({ text, status = 0, event = "pull_request", command = "scan" }) {
  const dir = mkdtempSync(join(tmpdir(), "vitni-vuln-test-"));
  const tool = (path, script) => {
    writeFileSync(path, `#!/bin/sh\n${script}\n`);
    chmodSync(path, 0o755);
  };
  try {
    mkdirSync(join(dir, "bin"));
    mkdirSync(join(dir, "sdk", "bin"), { recursive: true });
    tool(join(dir, "bin", "go"), `echo "${join(dir, "sdk")}"`);
    tool(join(dir, "sdk", "bin", "go"), "exit 0");
    writeFileSync(join(dir, "output.json"), text);
    tool(join(dir, "bin", "govulncheck"), `command -v go > "${join(dir, "used-go")}"\ncat "${join(dir, "output.json")}"\nexit ${status}`);
    symlinkSync(SCRIPT, join(dir, "linked.mjs"));
    writeFileSync(join(dir, "go-vuln.json"), "left over from an earlier run");
    const run = spawnSync(process.execPath, [join(dir, "linked.mjs"), command], {
      cwd: dir, encoding: "utf8", timeout: 30_000,
      env: { PATH: `${join(dir, "bin")}:/usr/bin:/bin`, HOME: dir, EVENT: event },
    });
    const file = join(dir, "go-vuln.json");
    return {
      ...run,
      result: existsSync(file) ? readFileSync(file, "utf8") : undefined,
      usedGo: existsSync(join(dir, "used-go")) ? readFileSync(join(dir, "used-go"), "utf8").trim() : undefined,
      sdkGo: join(dir, "sdk", "bin", "go"),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("the script writes the result and exits 0 on a clean scan, with the toolchain's go first on PATH", () => {
  const run = cli({ text: printed(CLEAN, PIN) });
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.deepEqual(JSON.parse(run.result).subjects.tree.advisories, []);
  assert.equal(run.usedGo, run.sdkGo);
});

test("the script writes the result and then exits 1 when an advisory is reachable", () => {
  const run = cli({ text: printed(AFFECTED, PIN) });
  assert.equal(run.status, 1, run.stdout + run.stderr);
  assert.equal(JSON.parse(run.result).subjects.tree.advisories.length, 6);
  assert.match(run.stdout, new RegExp(`::error::.*tree ${REACHED}.*fix`));
});

test("the script stays green on unreachable advisories and reports each", () => {
  const run = cli({ text: printed(AFFECTED, PIN, (m) => (m.finding?.osv === REACHED ? undefined : m)) });
  assert.equal(run.status, 0, run.stdout + run.stderr);
  for (const id of UNREACHED) assert.ok(run.stdout.includes(id), id);
});

test("a scan that does not count exits 1, says why and leaves no result, not even an old one", () => {
  const run = cli({ text: printed(CLEAN, PIN), status: 2 });
  assert.equal(run.status, 1);
  assert.match(run.stdout, /::error::.*tree.*exit(ed)? 2/);
  assert.equal(run.result, undefined);
});

test("an unknown command fails", () => {
  const run = cli({ text: CLEAN, command: "scna" });
  assert.equal(run.status, 1);
  assert.match(run.stdout, /::error::usage/);
});

// ---- report ----------------------------------------------------------------

const BOT = "github-actions[bot]";
const subject = (advisories, fields = {}) => ({ toolchain: GOOD, db_last_modified: "2026-12-16T21:59:06Z", advisories, ...fields });
const resultOf = (tree = [], published = []) => ({ subjects: { tree: subject(tree), published: subject(published, { tag: TAGGED }) } });
const adv = (id, reachable) => ({ id, reachable });
// The marker names what was judged, then what was found there.
const JUDGED = [`published@${TAGGED}@go${GOOD}`, `tree@go${GOOD}`];
const marker = (...entries) => `<!-- go-vuln: ${[...JUDGED, ...entries].sort().join(",")} -->`;
const issue = (number, fields = {}) => ({ number, state: "open", user: { login: BOT }, body: marker(`tree:${REACHED}:yes`), ...fields });
const closed = (number, by, fields = {}) => issue(number, { state: "closed", closed_at: `2026-12-0${number}T00:00:00Z`, closed_by: { login: by }, ...fields });
const REPORT_ENV = { GITHUB_REPOSITORY: "o/r", ASSIGNEE: "someone", RUN_URL: "https://example.test/runs/1" };

// The repository's issues behind a fake API. Writes are recorded, not applied.
function tracker(issues, { assigned = true } = {}) {
  const writes = [];
  const logs = [];
  return {
    writes, logs,
    api: async (method, path, body) => {
      if (method !== "GET") {
        writes.push([method, path, body]);
        return { number: 99, assignees: assigned ? (body?.assignees ?? []).map((login) => ({ login })) : [] };
      }
      const page = path.match(/^repos\/o\/r\/issues\?state=all&per_page=100&page=(\d+)$/);
      if (page) return issues.slice((page[1] - 1) * 100, page[1] * 100).map(({ closed_by, ...listed }) => listed);
      const one = path.match(/^repos\/o\/r\/issues\/(\d+)$/);
      const found = one && issues.find((i) => i.number === Number(one[1]));
      if (found) return found;
      throw new Error(`HTTP 404 for ${path}`);
    },
  };
}
async function told(result, issues, options) {
  const t = tracker(issues, options);
  await report(REPORT_ENV, { api: t.api, log: (l) => t.logs.push(l), read: () => (typeof result === "string" ? result : JSON.stringify(result)) });
  return t.writes;
}
const kinds = (writes) => writes.map(([method, path]) => `${method} ${path.replace("repos/o/r/", "")}`);
const OPENED = ["POST issues"];
const ON_TREE = resultOf([adv(REACHED, true)]);
const QUIET = resultOf([], [adv(UNREACHED[0], false)]);

test("actionable is any advisory on the tree, or a reachable one on the published binary", async () => {
  assert.deepEqual(kinds(await told(ON_TREE, [])), OPENED);
  assert.deepEqual(kinds(await told(resultOf([adv(UNREACHED[0], false)]), [])), OPENED);
  assert.deepEqual(kinds(await told(resultOf([], [adv(REACHED, true)]), [])), OPENED);
  assert.deepEqual(await told(QUIET, []), []);
  assert.deepEqual(await told(resultOf(), []), []);
});

test("a new issue is assigned, carries the marker with every subject, id and reachability, and says what to do", async () => {
  const [[, , body]] = await told(resultOf([adv(UNREACHED[0], false)], [adv(UNREACHED[0], false), adv(REACHED, true)]), []);
  assert.deepEqual(body.assignees, ["someone"]);
  assert.ok(body.title);
  assert.equal(body.labels, undefined);
  assert.ok(body.body.startsWith(`${marker(`published:${UNREACHED[0]}:no`, `published:${REACHED}:yes`, `tree:${UNREACHED[0]}:no`)}\n`), body.body);
  for (const part of [REACHED, UNREACHED[0], TAGGED, `go${GOOD}`, "`fix`", "`ci`", REPORT_ENV.RUN_URL]) assert.ok(body.body.includes(part), part);
});

test("an assignee the API did not take fails the run", async () => {
  await assert.rejects(told(ON_TREE, [], { assigned: false }), /assign/);
});

test("actionable with an open issue: a different list updates the body and comments, the same list changes nothing", async () => {
  const other = issue(3, { body: marker(`tree:${UNREACHED[0]}:no`) });
  const writes = await told(ON_TREE, [other]);
  assert.deepEqual(kinds(writes), ["POST issues/3/comments", "PATCH issues/3"]);
  assert.ok(writes[1][2].body.startsWith(marker(`tree:${REACHED}:yes`)));
  assert.deepEqual(Object.keys(writes[1][2]), ["body"]);
  assert.deepEqual(await told(ON_TREE, [issue(3)]), []);
  assert.deepEqual(await told(ON_TREE, [issue(3, { body: `${marker(`tree:${REACHED}:yes`)}\r\n\r\nedited by hand` })]), []);
});

test("another published tag or another Go version is a different list, although the advisories are the same", async () => {
  for (const change of [
    (r) => { r.subjects.published.tag = "go/v0.7.4"; },
    (r) => { r.subjects.published.toolchain = BAD; },
    (r) => { r.subjects.tree.toolchain = BAD; },
  ]) {
    const moved = resultOf([adv(REACHED, true)]);
    change(moved);
    const writes = await told(moved, [issue(3)]);
    assert.deepEqual(kinds(writes), ["POST issues/3/comments", "PATCH issues/3"]);
    for (const s of Object.values(moved.subjects)) assert.ok(writes[1][2].body.includes(`go${s.toolchain}`));
    assert.ok(writes[1][2].body.includes(moved.subjects.published.tag));
    // the body it wrote is then the same list
    assert.deepEqual(await told(moved, [issue(3, { body: writes[1][2].body })]), []);
  }
});

// The script itself with a fake `gh`, which records what it was asked and gets
// on stdin. The result is read from RESULT_FILE, never from the checkout.
function reportWithGh(result, issues) {
  const dir = mkdtempSync(join(tmpdir(), "vitni-vuln-gh-"));
  try {
    const log = join(dir, "calls");
    writeFileSync(join(dir, "gh"), `#!${process.execPath}
const { appendFileSync, readFileSync } = require("node:fs");
const argv = process.argv.slice(2);
const stdin = argv.includes("--input") ? readFileSync(0, "utf8") : "";
appendFileSync(${JSON.stringify(log)}, JSON.stringify([argv, stdin]) + "\\n");
const get = argv[2] === "GET";
console.log(JSON.stringify(get ? ${JSON.stringify(issues)} : { number: 99, assignees: [{ login: "someone" }] }));
`);
    chmodSync(join(dir, "gh"), 0o755);
    mkdirSync(join(dir, "elsewhere"));
    writeFileSync(join(dir, "elsewhere", "result.json"), JSON.stringify(result));
    writeFileSync(join(dir, "go-vuln.json"), "planted in the working directory");
    const run = spawnSync(process.execPath, [SCRIPT, "report"], {
      cwd: dir, encoding: "utf8", timeout: 30_000,
      env: { ...REPORT_ENV, PATH: `${dir}:/usr/bin:/bin`, HOME: dir, RESULT_FILE: join(dir, "elsewhere", "result.json") },
    });
    assert.equal(run.status, 0, run.stdout + run.stderr);
    return readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const sent = (method, path) => ["api", "--method", method, path, "--input", "-"];
const LISTING = [["api", "--method", "GET", "repos/o/r/issues?state=all&per_page=100&page=1"], ""];

test("each write reaches gh with its method, path and body", () => {
  const opened = reportWithGh(ON_TREE, []);
  assert.deepEqual(opened[0], LISTING);
  assert.equal(opened.length, 2);
  assert.deepEqual(opened[1][0], sent("POST", "repos/o/r/issues"));
  const made = JSON.parse(opened[1][1]);
  assert.deepEqual(made.assignees, ["someone"]);
  assert.equal(made.title, "Go vulnerability scan: advisories need action");
  assert.ok(made.body.startsWith(marker(`tree:${REACHED}:yes`)), made.body);

  const updated = reportWithGh(ON_TREE, [issue(3, { body: marker() })]);
  assert.deepEqual(updated.slice(1).map(([argv]) => argv), [sent("POST", "repos/o/r/issues/3/comments"), sent("PATCH", "repos/o/r/issues/3")]);
  assert.match(JSON.parse(updated[1][1]).body, /changed.*https:\/\/example\.test\/runs\/1/);
  assert.ok(JSON.parse(updated[2][1]).body.startsWith(marker(`tree:${REACHED}:yes`)));

  const shut = reportWithGh(resultOf(), [issue(3)]);
  assert.deepEqual(shut.slice(1).map(([argv]) => argv), [sent("POST", "repos/o/r/issues/3/comments"), sent("PATCH", "repos/o/r/issues/3")]);
  assert.match(JSON.parse(shut[1][1]).body, /Nothing needs action.*https:\/\/example\.test\/runs\/1/);
  assert.deepEqual(JSON.parse(shut[2][1]), { state: "closed", state_reason: "completed" });
});

test("an advisory that turns reachable is a different list", async () => {
  const before = issue(3, { body: marker(`tree:${REACHED}:no`) });
  assert.deepEqual(kinds(await told(ON_TREE, [before])), ["POST issues/3/comments", "PATCH issues/3"]);
});

test("closed by a person acknowledges the list; a different list or a close by the workflow opens a new one", async () => {
  assert.deepEqual(await told(ON_TREE, [closed(3, "someone")]), []);
  assert.deepEqual(kinds(await told(ON_TREE, [closed(3, BOT)])), OPENED);
  assert.deepEqual(kinds(await told(ON_TREE, [closed(3, "someone", { body: marker(`tree:${UNREACHED[0]}:no`) })])), OPENED);
});

test("without an open issue the latest closed one is judged", async () => {
  // issue 4 was opened after 5 but closed before it
  const older = closed(4, BOT, { closed_at: "2026-12-01T00:00:00Z" });
  const newer = closed(5, "someone", { closed_at: "2026-12-02T00:00:00Z" });
  assert.deepEqual(await told(ON_TREE, [older, newer]), []);
  assert.deepEqual(kinds(await told(ON_TREE, [{ ...older, closed_at: "2026-12-03T00:00:00Z" }, newer])), OPENED);
});

test("an open issue wins over closed ones and is found past the first page", async () => {
  const noise = Array.from({ length: 100 }, (_, n) => ({ number: n + 100, state: "open", user: { login: "x" }, body: null }));
  assert.deepEqual(await told(ON_TREE, [closed(3, BOT), ...noise, issue(7)]), []);
});

test("nothing actionable comments on and closes the open issue, and touches no closed one", async () => {
  for (const result of [QUIET, resultOf()]) {
    const writes = await told(result, [issue(3)]);
    assert.deepEqual(kinds(writes), ["POST issues/3/comments", "PATCH issues/3"]);
    assert.deepEqual(writes[1][2], { state: "closed", state_reason: "completed" });
    assert.deepEqual(await told(result, [closed(3, "someone")]), []);
  }
});

test("an issue with the marker that someone else opened, or a pull request, is not the tracking issue", async () => {
  const foreign = issue(3, { user: { login: "someone-else" } });
  const pr = issue(4, { pull_request: { url: "x" } });
  const unmarked = issue(5, { body: "Go vulnerability scan" });
  assert.deepEqual(kinds(await told(ON_TREE, [foreign, pr, unmarked])), OPENED);
  assert.deepEqual(await told(resultOf(), [foreign, pr, unmarked]), []);
});

test("not knowing who closed the issue changes nothing and fails", async () => {
  await assert.rejects(told(ON_TREE, [closed(3, BOT, { closed_by: null })]), /closed/);
});

const good = resultOf([adv(REACHED, true)]);
const bent = (change) => {
  const copy = structuredClone(good);
  change(copy);
  return JSON.stringify(copy);
};
for (const [name, text] of [
  ["missing", undefined],
  ["not JSON", "{"],
  ["null", "null"],
  ["without subjects", "{}"],
  ["with only the tree judged", bent((r) => delete r.subjects.published)],
  ["with only the published release judged", bent((r) => delete r.subjects.tree)],
  ["with an unknown subject", bent((r) => { r.subjects.other = r.subjects.tree; })],
  ["without an advisory list", bent((r) => delete r.subjects.tree.advisories)],
  ["with an id that could break the marker", bent((r) => { r.subjects.tree.advisories[0].id = "GO-2026-1 --> @x"; })],
  ["with reachable that is no boolean", bent((r) => { r.subjects.tree.advisories[0].reachable = "no"; })],
  ["with a toolchain that is not X.Y.Z", bent((r) => { r.subjects.published.toolchain = "go1 @x"; })],
  ["with a tag that is not a Go release tag", bent((r) => { r.subjects.published.tag = "main"; })],
  ["with a database date that is not one", bent((r) => { r.subjects.tree.db_last_modified = "[x](y)"; })],
]) {
  test(`a result ${name} changes nothing and fails`, async () => {
    const t = tracker([issue(3, { body: marker(`tree:${UNREACHED[0]}:no`) })]);
    let asked = 0;
    const read = () => {
      if (text === undefined) throw new Error("ENOENT: go-vuln.json");
      return text;
    };
    await assert.rejects(report(REPORT_ENV, { api: async (...a) => { asked++; return t.api(...a); }, log: () => {}, read }), /scan result.*issue is unchanged/);
    assert.equal(asked, 0);
  });
}

test("a failing or malformed API answer changes nothing", async () => {
  for (const api of [async () => { throw new Error("HTTP 502"); }, async () => ({ message: "no" })]) {
    let writes = 0;
    await assert.rejects(report(REPORT_ENV, {
      api: async (method, ...rest) => { if (method !== "GET") writes++; return api(method, ...rest); },
      log: () => {}, read: () => JSON.stringify(good),
    }));
    assert.equal(writes, 0);
  }
});

test("no assignee stops the report before it reads anything", async () => {
  await assert.rejects(report({ ...REPORT_ENV, ASSIGNEE: "" }, { api: async () => assert.fail("asked"), log: () => {}, read: () => JSON.stringify(good) }), /ASSIGNEE/);
});
