// Behaviour of conformance/release-gate.mjs, the script that decides whether a
// release may publish (`gate`) and whether it published all it was asked to
// (`complete`). The clock, the wait and the API reader are fakes: nothing here
// sleeps or calls the network.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gate, unfinished } from "./release-gate.mjs";

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "release-gate.mjs");
const SHA = "a".repeat(40);
const OTHER = "b".repeat(40);
const RUNS = (sha) => `repos/o/r/actions/workflows/conformance.yml/runs?head_sha=${sha}&event=push&branch=main&per_page=100`;
const COMPARE = (sha) => `repos/o/r/compare/main...${sha}?per_page=1`;
const TAG = (tag) => `repos/o/r/commits/refs/tags/${tag}`;

const runOf = (fields = {}, sha = SHA) => ({
  run_number: 7, status: "completed", conclusion: "success", head_sha: sha, event: "push", head_branch: "main",
  html_url: "https://example.test/runs/7", ...fields,
});
const runs = (...list) => ({ workflow_runs: list });
const GREEN = runs(runOf());

// Each path answers from its own list, one entry per call; the last entry
// repeats. An Error entry is thrown. An unknown path is an API error.
function world(routes) {
  const calls = [];
  const logs = [];
  const clock = { ms: 0 };
  const left = new Map(Object.entries(routes).map(([path, answers]) => [path, [...answers]]));
  return {
    calls, logs, clock,
    io: {
      api: async (path) => {
        calls.push(path);
        const queue = left.get(path);
        if (!queue) throw new Error(`HTTP 404 for ${path}`);
        const answer = queue.length > 1 ? queue.shift() : queue[0];
        if (answer instanceof Error) throw answer;
        return answer;
      },
      now: () => clock.ms,
      sleep: async (ms) => { clock.ms += ms; },
      log: (line) => logs.push(line),
    },
  };
}
const onMain = (status = "behind") => [{ status }];
const push = { EVENT: "push", GITHUB_REPOSITORY: "o/r", RELEASE_SHA: SHA };
const dispatch = (inputs) => ({ EVENT: "workflow_dispatch", GITHUB_REPOSITORY: "o/r", RELEASE_SHA: "", PUBLISH_REF: "", GO_TAG: "", ...inputs });
const greenWorld = (answers = [GREEN], compare = onMain()) => world({ [COMPARE(SHA)]: compare, [RUNS(SHA)]: answers });

test("a commit on main with a successful push run passes at once", async () => {
  for (const status of ["behind", "identical"]) {
    const w = greenWorld([GREEN], onMain(status));
    assert.deepEqual(await gate(push, w.io), { npm_sha: SHA, go_sha: SHA });
    assert.equal(w.clock.ms, 0);
    assert.ok(w.logs.some((l) => l.includes(SHA) && l.includes("https://example.test/runs/7")), w.logs.join("\n"));
  }
});

for (const conclusion of ["failure", "cancelled", "skipped", "neutral", "timed_out", "action_required", "stale", "startup_failure", null]) {
  test(`a completed run that concluded ${conclusion} fails at once`, async () => {
    const w = greenWorld([runs(runOf({ conclusion }))]);
    await assert.rejects(gate(push, w.io), (e) => {
      assert.ok(e.message.includes(SHA), e.message);
      assert.ok(e.message.includes("https://example.test/runs/7"), e.message);
      assert.match(e.message, new RegExp(`ended '${conclusion}'.*re-run.*failed jobs.*fix forward`, "i"));
      return true;
    });
    assert.equal(w.clock.ms, 0);
  });
}

test("a run that is still going is waited for, every 15 seconds, then judged", async () => {
  for (const status of ["queued", "in_progress", "waiting", "pending", "requested"]) {
    const going = runs(runOf({ status, conclusion: null }));
    const w = greenWorld([going, going, GREEN]);
    assert.deepEqual(await gate(push, w.io), { npm_sha: SHA, go_sha: SHA }, status);
    assert.equal(w.clock.ms, 30_000, status);
    assert.equal(w.calls.filter((c) => c === RUNS(SHA)).length, 3, status);
  }
});

test("a run still going when it turns red fails then, not at the deadline", async () => {
  const w = greenWorld([runs(runOf({ status: "in_progress", conclusion: null })), runs(runOf({ conclusion: "failure" }))]);
  await assert.rejects(gate(push, w.io), /ended 'failure'/);
  assert.equal(w.clock.ms, 15_000);
});

// The four states that are waited for. Each must stop at 20 minutes, not
// before, and say what it was looking at.
const NEVER_SETTLES = [
  ["still running", [runs(runOf({ status: "in_progress", conclusion: null }))], /example\.test\/runs\/7 is in_progress/],
  ["no run", [runs()], /no push run of conformance\.yml/],
  ["an API error that does not clear", [new Error("HTTP 502")], /HTTP 502/],
  ["an answer without a run list", [{ message: "oops" }], /workflow_runs/],
  ["an empty answer", [null], /workflow_runs/],
  ["a run without a status", [runs(runOf({ status: undefined }))], /status/],
  ["a run without a number", [runs(runOf({ run_number: undefined }))], /run_number/],
];
for (const [name, answers, seen] of NEVER_SETTLES) {
  test(`${name}: the gate fails after 20 minutes`, async () => {
    const w = greenWorld(answers);
    await assert.rejects(gate(push, w.io), (e) => {
      assert.ok(e.message.includes(SHA), e.message);
      assert.match(e.message, /20 minutes/);
      assert.match(e.message, seen);
      assert.match(e.message, /CONTRIBUTING\.md/);
      return true;
    });
    assert.equal(w.clock.ms, 20 * 60_000);
  });
}

test("an API error that clears does not fail the gate", async () => {
  const w = greenWorld([new Error("HTTP 502"), {}, GREEN], [new Error("HTTP 500"), { status: "behind" }]);
  assert.deepEqual(await gate(push, w.io), { npm_sha: SHA, go_sha: SHA });
  assert.equal(w.clock.ms, 45_000);
});

test("a run that appears late is judged", async () => {
  const w = greenWorld([runs(), GREEN]);
  assert.deepEqual(await gate(push, w.io), { npm_sha: SHA, go_sha: SHA });
});

test("the newest run decides, whatever the order of the list", async () => {
  const older = runOf({ run_number: 3 });
  const newer = runOf({ run_number: 9, conclusion: "failure" });
  for (const list of [runs(older, newer), runs(newer, older)]) {
    await assert.rejects(gate(push, greenWorld([list]).io), /ended 'failure'/);
  }
  const green = runOf({ run_number: 9 });
  const red = runOf({ run_number: 3, conclusion: "failure" });
  assert.deepEqual(await gate(push, greenWorld([runs(red, green)]).io), { npm_sha: SHA, go_sha: SHA });
});

test("a green pull request run does not stand in for the missing push run", async () => {
  // The query asks for push runs on main. An answer that carries another run
  // anyway is not believed.
  for (const stray of [{ event: "pull_request" }, { head_branch: "ci/x" }, { head_sha: OTHER }]) {
    const w = greenWorld([runs(runOf(stray))]);
    await assert.rejects(gate(push, w.io), /no push run of conformance\.yml/, JSON.stringify(stray));
    assert.ok(w.calls.includes(RUNS(SHA)), "asks for push runs on main");
  }
});

test("a commit that is not on main fails at once, and no run of it is read", async () => {
  for (const status of ["ahead", "diverged"]) {
    const w = greenWorld([GREEN], onMain(status));
    await assert.rejects(gate(push, w.io), (e) => {
      assert.ok(e.message.includes(SHA), e.message);
      assert.match(e.message, new RegExp(`not on main.*${status}`));
      return true;
    });
    assert.equal(w.clock.ms, 0);
    assert.ok(!w.calls.includes(RUNS(SHA)));
  }
});

test("a compare answer it does not know is not read as on main", async () => {
  for (const answer of [{}, { status: "newword" }, null]) {
    await assert.rejects(gate(push, greenWorld([GREEN], [answer]).io), /20 minutes.*compare/s, JSON.stringify(answer));
  }
});

test("on a push an empty or malformed release sha fails and GITHUB_SHA is never used", async () => {
  for (const RELEASE_SHA of ["", undefined, "main", SHA.slice(0, 7)]) {
    const w = greenWorld();
    await assert.rejects(gate({ ...push, RELEASE_SHA, GITHUB_SHA: SHA }, w.io), /release-please.*sha/, String(RELEASE_SHA));
    assert.deepEqual(w.calls, []);
  }
});

test("on a push release-please's sha wins over a different GITHUB_SHA", async () => {
  const w = world({ [COMPARE(SHA)]: onMain(), [RUNS(SHA)]: [runs(runOf({ conclusion: "failure" }))], [COMPARE(OTHER)]: onMain(), [RUNS(OTHER)]: [runs(runOf({}, OTHER))] });
  await assert.rejects(gate({ ...push, GITHUB_SHA: OTHER }, w.io), /ended 'failure'/);
  assert.ok(w.calls.every((c) => !c.includes(OTHER)));
});

test("an event that is neither a push nor a dispatch fails", async () => {
  for (const EVENT of ["pull_request", "", undefined]) {
    await assert.rejects(gate({ ...push, EVENT }, greenWorld().io), /event/);
  }
});

test("a dispatch naming no input fails", async () => {
  const w = greenWorld();
  await assert.rejects(gate(dispatch({}), w.io), /publish_ref.*go_tag/);
  assert.deepEqual(w.calls, []);
});

const tagged = (extra = {}) => world({
  [TAG("v1.2.3")]: [{ sha: SHA }],
  [TAG("go/v1.2.3")]: [{ sha: OTHER }],
  [COMPARE(SHA)]: onMain(), [RUNS(SHA)]: [GREEN],
  [COMPARE(OTHER)]: onMain(), [RUNS(OTHER)]: [runs(runOf({}, OTHER))],
  ...extra,
});

test("a dispatch judges the commit of each tag it names, and outputs only those", async () => {
  assert.deepEqual(await gate(dispatch({ PUBLISH_REF: "v1.2.3" }), tagged().io), { npm_sha: SHA, go_sha: "" });
  assert.deepEqual(await gate(dispatch({ GO_TAG: "go/v1.2.3" }), tagged().io), { npm_sha: "", go_sha: OTHER });
  assert.deepEqual(await gate(dispatch({ PUBLISH_REF: "v1.2.3", GO_TAG: "go/v1.2.3" }), tagged().io), { npm_sha: SHA, go_sha: OTHER });
});

test("a tag is resolved as a tag, so a branch of the same name cannot answer", async () => {
  const w = tagged();
  await gate(dispatch({ PUBLISH_REF: "v1.2.3", GO_TAG: "go/v1.2.3" }), w.io);
  assert.deepEqual(w.calls.filter((c) => c.includes("/commits/")), [TAG("v1.2.3"), TAG("go/v1.2.3")]);
});

test("one good tag and one bad tag block both", async () => {
  const red = { [RUNS(OTHER)]: [runs(runOf({ conclusion: "failure" }, OTHER))] };
  const stray = { [COMPARE(SHA)]: onMain("diverged") };
  await assert.rejects(gate(dispatch({ PUBLISH_REF: "v1.2.3", GO_TAG: "go/v1.2.3" }), tagged(red).io), new RegExp(OTHER));
  await assert.rejects(gate(dispatch({ PUBLISH_REF: "v1.2.3", GO_TAG: "go/v1.2.3" }), tagged(stray).io), new RegExp(SHA));
});

test("a tag that does not exist is refused at once, by name", async () => {
  for (const answer of [
    "gh: No commit found for SHA: refs/tags/v9.9.9 (HTTP 422)",
    "gh: Not Found (HTTP 404)",
  ]) {
    const w = world({ [TAG("v9.9.9")]: [new Error(answer)] });
    await assert.rejects(gate(dispatch({ PUBLISH_REF: "v9.9.9" }), w.io), /there is no tag v9\.9\.9.*HTTP 4/, answer);
    assert.equal(w.clock.ms, 0, answer);
    assert.equal(w.calls.length, 1, answer);
  }
});

test("any other failure to resolve a tag is retried", async () => {
  for (const [answer, seen] of [[new Error("gh: Bad gateway (HTTP 502)"), /HTTP 502/], [new Error("gh: rate limit (HTTP 403)"), /HTTP 403/], [{ sha: "" }, /commit/]]) {
    const w = world({ [TAG("v9.9.9")]: [answer] });
    await assert.rejects(gate(dispatch({ PUBLISH_REF: "v9.9.9" }), w.io), (e) => {
      assert.match(e.message, /v9\.9\.9.*20 minutes/s);
      assert.match(e.message, seen);
      return true;
    });
    assert.equal(w.clock.ms, 20 * 60_000);
  }
});

test("a tag value that could leave the tags namespace is refused before any request", async () => {
  for (const bad of ["../heads/main", "v1/../../heads/x", "a..b", ".", "v1//x", "/v1"]) {
    const w = tagged();
    await assert.rejects(gate(dispatch({ PUBLISH_REF: bad }), w.io), /not a tag name/, bad);
    assert.deepEqual(w.calls, [], bad);
  }
});

test("a tag cannot smuggle a query or a line into the request", async () => {
  const w = world({});
  await assert.rejects(gate(dispatch({ PUBLISH_REF: "v1?per_page=1#x\n::warning::y" }), w.io), (e) => {
    assert.ok(!e.message.includes("\n"), JSON.stringify(e.message));
    return true;
  });
  assert.equal(w.calls[0], TAG("v1%3Fper_page%3D1%23x%0A%3A%3Awarning%3A%3Ay"));
});

test("the 20 minutes are one budget for the whole gate", async () => {
  const going = runs(runOf({ status: "in_progress", conclusion: null }));
  const slow = { [RUNS(SHA)]: [...Array(60).fill(going), GREEN], [RUNS(OTHER)]: [runs(runOf({ status: "queued", conclusion: null }, OTHER))] };
  const w = tagged(slow);
  await assert.rejects(gate(dispatch({ PUBLISH_REF: "v1.2.3", GO_TAG: "go/v1.2.3" }), w.io), /20 minutes/);
  assert.equal(w.clock.ms, 20 * 60_000);
});

// ---- complete: did the run publish all it was asked to? ----

const JOBS = ["dispatch-inputs", "release-please", "gate", "publish-npm", "tag-go", "go-release", "build-binaries", "release-assets"];
const needs = (results = {}, releases = "") => Object.fromEntries(JOBS.map((job) => [job, {
  result: results[job] ?? "success",
  outputs: job === "release-please" ? { releases_created: releases } : {},
}]));
const released = (results) => unfinished({ EVENT: "push", NEEDS: JSON.stringify(needs(results, "true")) });
const dispatched = (inputs, results) => unfinished({ ...dispatch(inputs), NEEDS: JSON.stringify(needs(results)) });

test("a release is complete only when npm, the Go tag and the assets all ended in success", () => {
  assert.deepEqual(released({}), []);
  for (const job of ["publish-npm", "tag-go", "release-assets"]) {
    for (const result of ["failure", "skipped", "cancelled", ""]) {
      assert.deepEqual(released({ [job]: result }), [`${job} ended '${result}'`], `${job} ${result}`);
    }
  }
});

test("each dispatch input expects its own job, and nothing else", () => {
  const cases = [
    [{ PUBLISH_REF: "v1.2.3" }, ["publish-npm"]],
    [{ GO_TAG: "go/v1.2.3" }, ["release-assets"]],
    [{ PUBLISH_REF: "v1.2.3", GO_TAG: "go/v1.2.3" }, ["publish-npm", "release-assets"]],
  ];
  for (const [inputs, expected] of cases) {
    const onlyExpected = Object.fromEntries(JOBS.map((job) => [job, expected.includes(job) ? "success" : "skipped"]));
    assert.deepEqual(dispatched(inputs, onlyExpected), [], JSON.stringify(inputs));
    for (const job of expected) {
      for (const result of ["failure", "skipped", "cancelled"]) {
        assert.deepEqual(dispatched(inputs, { ...onlyExpected, [job]: result }), [`${job} ended '${result}'`], `${job} ${result}`);
      }
    }
  }
});

test("a push that released nothing expects nothing", () => {
  const skipped = Object.fromEntries(JOBS.map((job) => [job, "skipped"]));
  for (const releases of ["", "false"]) {
    assert.deepEqual(unfinished({ EVENT: "push", NEEDS: JSON.stringify(needs(skipped, releases)) }), []);
  }
});

test("an expected job that is not in needs counts as not done", () => {
  const partial = needs({}, "true");
  delete partial["release-assets"];
  assert.deepEqual(unfinished({ EVENT: "push", NEEDS: JSON.stringify(partial) }), ["release-assets ended 'undefined'"]);
});

test("complete refuses what it cannot read", () => {
  assert.throws(() => unfinished({ EVENT: "push", NEEDS: "" }));
  assert.throws(() => unfinished({ EVENT: "push", NEEDS: "{}" }), /release-please/);
  assert.throws(() => unfinished({ EVENT: "schedule", NEEDS: JSON.stringify(needs()) }), /event/);
});

// ---- the command line the workflow runs ----

// Run the script with a fake gh that answers `api <path>` from a table and
// records its arguments.
function cli(args, env, answers, body, script = SCRIPT) {
  const dir = mkdtempSync(join(tmpdir(), "vitni-gate-"));
  try {
    const log = join(dir, "gh.log");
    writeFileSync(join(dir, "gh"), `#!${process.execPath}
const fs = require("node:fs");
const argv = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(argv) + "\\n");
const answers = ${JSON.stringify(answers)};
if (!(argv[1] in answers)) { console.error("gh: Not Found (HTTP 404)"); process.exit(1); }
process.stdout.write(JSON.stringify(answers[argv[1]]));
`);
    chmodSync(join(dir, "gh"), 0o755);
    const output = join(dir, "output");
    writeFileSync(output, "");
    const res = spawnSync(process.execPath, [typeof script === "function" ? script(dir) : script, ...args], {
      encoding: "utf8", timeout: 30_000,
      env: { PATH: `${dir}:${process.env.PATH}`, GITHUB_OUTPUT: output, ...env },
    });
    const calls = () => readFileSync(log, "utf8").trim().split("\n").map(JSON.parse);
    body(res, readFileSync(output, "utf8"), calls);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const ANSWERS = { [COMPARE(SHA)]: { status: "behind" }, [RUNS(SHA)]: GREEN };

test("`gate` writes both outputs and only reads the API", () => {
  cli(["gate"], push, ANSWERS, (res, output, calls) => {
    assert.equal(res.status, 0, res.stdout + res.stderr);
    assert.equal(output, `npm_sha=${SHA}\ngo_sha=${SHA}\n`);
    assert.deepEqual(calls(), [["api", COMPARE(SHA)], ["api", RUNS(SHA)]]);
  });
});

test("`gate` runs when started through a symlink", () => {
  const link = (dir) => {
    symlinkSync(SCRIPT, join(dir, "linked.mjs"));
    return join(dir, "linked.mjs");
  };
  cli(["gate"], push, ANSWERS, (res, output) => assert.match(output, /^npm_sha=/, res.stdout + res.stderr), link);
});

test("`gate` exits 1 with one error line and no output", () => {
  const red = { ...ANSWERS, [RUNS(SHA)]: runs(runOf({ conclusion: "failure" })) };
  cli(["gate"], push, red, (res, output) => {
    assert.equal(res.status, 1);
    assert.match(res.stdout, /^::error::.*ended 'failure'/m);
    assert.equal(output, "");
  });
  cli(["gate"], { ...push, RELEASE_SHA: "" }, ANSWERS, (res, output) => {
    assert.equal(res.status, 1);
    assert.match(res.stdout, /^::error::/m);
    assert.equal(output, "");
  });
});

test("`complete` passes or fails the job", () => {
  cli(["complete"], { EVENT: "push", NEEDS: JSON.stringify(needs({}, "true")) }, {}, (res) => assert.equal(res.status, 0, res.stdout + res.stderr));
  cli(["complete"], { EVENT: "push", NEEDS: JSON.stringify(needs({ "tag-go": "skipped" }, "true")) }, {}, (res) => {
    assert.equal(res.status, 1);
    assert.match(res.stdout, /^::error::.*tag-go ended 'skipped'/m);
  });
});

test("a missing or unknown command fails", () => {
  for (const args of [[], ["gates"]]) {
    cli(args, push, ANSWERS, (res, output) => {
      assert.equal(res.status, 1, JSON.stringify(args));
      assert.equal(output, "");
    });
  }
});

test("the heading the error messages send the reader to exists", () => {
  const heading = readFileSync(SCRIPT, "utf8").match(/CONTRIBUTING\.md, '([^']+)'/);
  assert.ok(heading, "the script names a CONTRIBUTING.md heading");
  const contributing = readFileSync(join(dirname(SCRIPT), "..", "CONTRIBUTING.md"), "utf8");
  assert.ok(contributing.split("\n").includes(`### ${heading[1]}`), heading[1]);
});
