// Self-tests for the conformance harness (runSuite), driven by scriptable fake
// implementations. Each test seeds ONE defect and asserts the harness names it.
//
//   node --test conformance/
import test, { afterEach } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, existsSync, rmSync, openSync, closeSync } from "node:fs";
import { devNull, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as harness from "./harness.mjs";
import { recordSpawns } from "./test-fixtures/spawn-recorder.mjs";

const { runSuite, formatReport, requiredImpls } = harness;

const HERE = dirname(fileURLToPath(import.meta.url));
const FAKE = join(HERE, "test-fixtures", "fake-impl.mjs");
const CATALOG = JSON.parse(readFileSync(join(HERE, "test-fixtures", "catalog.json"), "utf8"));
const ALL = ["alg:ES256", "alg:EdDSA", "canon:b64-strict", "canon:jcs"];

// Every temporary folder this file makes comes from here and is removed when the
// test that asked for it ends, whether it passed or not.
const tempDirs = [];
function tempDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function vec(name, command, profiles, anchor, extra = {}) {
  const v = { name, command, profiles, input: { n: name }, ...extra };
  if (anchor !== undefined) v.anchor = anchor;
  return v;
}

// Together these exercise every gating atom, so no atom is dead by accident.
const BASE = [
  vec("ed1", "verify", ["alg:EdDSA", "canon:b64-strict", "canon:jcs"], { valid: true }),
  vec("es1", "verify", ["alg:ES256", "canon:b64-strict", "canon:jcs"], { valid: true }),
  vec("j1", "jcs", ["canon:jcs"], { canonical_hex: "31" }),
  vec("d1", "digest", ["canon:b64-strict"], { digest_hex: "00" }),
];

// impl: [name, mode, {declared?, env?}]
function suite(vectors, impls, { floors, catalog = CATALOG, required, batchGuard, limitMs } = {}) {
  const dir = tempDir("vitni-harness-");
  for (const v of vectors) writeFileSync(join(dir, `${v.name}.json`), JSON.stringify(v));
  const list = impls.map(([name, mode = "echo-anchor", cfg = {}]) => ({
    name,
    argv: [process.execPath, FAKE, mode],
    env: {
      FAKE_VECTORS: dir,
      ...(cfg.declared ? { FAKE_DECLARED: JSON.stringify(cfg.declared) } : {}),
      ...(cfg.env ?? {}),
    },
  }));
  const fl = floors ?? Object.fromEntries(impls.map(([n]) => [n, "all"]));
  return { dir, ...runSuite({ impls: list, vectorsDir: dir, catalog, floors: fl, required, batchGuard, limitMs }) };
}

function assertFails(res, re, msg) {
  assert.ok(res.failures.some((l) => re.test(l)), `${msg ?? re}: no failure line matches; got:\n${res.failures.join("\n")}`);
  assert.ok(res.failures.every((l) => !l.includes("\n")), "every failure is exactly one line");
}

const TWO = [["a"], ["b"]];

test("baseline: two honest impls over a tiny suite pass", () => {
  const r = suite(BASE, TWO);
  assert.deepEqual(r.failures, []);
  assert.equal(r.total, 4);
  assert.equal(r.passed, 4);
});

test("S1.1 an unknown atom in a vector names the vector and the atom", () => {
  const r = suite([...BASE, vec("typo", "jcs", ["alg:EdDSa"], { canonical_hex: "31" })], TWO);
  assertFails(r, /UNKNOWN-ATOM typo.*alg:EdDSa/);
});

test("S1.2 an unknown atom in a declaration names the impl and the atom", () => {
  const r = suite(BASE, [["a"], ["b", "declare-unknown"]]);
  assertFails(r, /DECL-UNKNOWN b.*alg:Nope/);
});

test("S1.3 a stored cmd: atom is rejected as derived", () => {
  const r = suite([...BASE, vec("stored", "jcs", ["canon:jcs", "cmd:jcs"], { canonical_hex: "31" })], TWO);
  assertFails(r, /CMD-ATOM-STORED stored.*cmd:jcs/);
});

test("S1.4 a gating catalog atom with no vector is a dead atom", () => {
  const r = suite(BASE.filter((v) => v.name !== "d1" && v.name !== "ed1" && v.name !== "es1"), TWO);
  assertFails(r, /DEAD-ATOM canon:b64-strict/);
  assertFails(r, /DEAD-ATOM alg:EdDSA/);
});

test("S1.6 a vector without profiles is untagged", () => {
  const bare = vec("bare", "jcs", undefined, { canonical_hex: "31" });
  delete bare.profiles;
  assertFails(suite([...BASE, bare], TWO), /UNTAGGED bare/);
});

test("a vector pinning two stdin forms, or none, is a bad vector", () => {
  const both = vec("both", "jcs", ["canon:jcs"], { canonical_hex: "31" }, { input_raw: "{}" });
  const none = vec("none", "jcs", ["canon:jcs"], { canonical_hex: "31" });
  delete none.input;
  const r = suite([...BASE, both, none], TWO);
  assertFails(r, /BADVEC both.*exactly one/);
  assertFails(r, /BADVEC none.*exactly one/);
});

test("S1.12 an out-of-scope vector answered anyway is a silent answer", () => {
  const r = suite(BASE, [["a"], ["b", "silent-answer", { declared: ["alg:EdDSA", "canon:b64-strict", "canon:jcs"] }]],
    { floors: { a: "all", b: "all" } });
  assertFails(r, /SILENT-ANSWER es1 b.*alg:ES256/);
});

test("S1.13 an out-of-scope vector skipped silently fails (no output)", () => {
  const r = suite(BASE, [["a"], ["b", "silent-skip", { declared: ["alg:EdDSA", "canon:b64-strict", "canon:jcs"] }]],
    { floors: { a: "all", b: 3 } });
  assertFails(r, /EMPTY-OUTPUT es1 b/);
});

test("S1.13 an impl that exits non-zero on a vector fails", () => {
  const r = suite(BASE, [["a"], ["b", "crash"]], { floors: { a: "all", b: 0 } });
  assertFails(r, /RUNERR .* b=exit 3/);
});

test("S1.14 unsupported_command may not be conflated with unsupported_profile", () => {
  const bogus = vec("bogus", "not-a-command", [], { error: "unsupported_command" });
  const ok = suite([...BASE, bogus], TWO);
  assert.deepEqual(ok.failures, []);
  const bad = suite([...BASE, bogus], [["a"], ["b", "echo-anchor", { env: { FAKE_DECLINE_CMDS: "not-a-command" } }]],
    { floors: { a: "all", b: 4 } });
  assertFails(bad, /CONFLATED bogus b/);
});

test("S1.15 an impl lacking alg:ES256 declines an ES256 vector with exactly that atom", () => {
  const r = suite(BASE, [["a"], ["b", "echo-anchor", { declared: ["alg:EdDSA", "canon:b64-strict", "canon:jcs"] }]],
    { floors: { a: "all", b: 3 } });
  assert.deepEqual(r.failures, []);
  assert.equal(r.matrix.find((row) => row.group === "es1").cells.b, "0/1");
});

test("S1.15 declining with an atom that is not missing fails", () => {
  const r = suite(BASE, [["a"], ["b", "wrong-profile", { declared: ["alg:EdDSA", "canon:b64-strict", "canon:jcs"] }]],
    { floors: { a: "all", b: 3 } });
  assertFails(r, /BADDECLINE es1 b.*binding:local/);
});

test("S1.16 a decline without the profile member fails", () => {
  const r = suite(BASE, [["a"], ["b", "no-profile-member", { declared: ["alg:EdDSA", "canon:b64-strict", "canon:jcs"] }]],
    { floors: { a: "all", b: 3 } });
  assertFails(r, /BADDECLINE es1 b.*profile/);
});

test("S1.16 a decline with an extra member fails (exact bytes)", () => {
  const r = suite(BASE, [["a"], ["b", "extra-member", { declared: ["alg:EdDSA", "canon:b64-strict", "canon:jcs"] }]],
    { floors: { a: "all", b: 3 } });
  assertFails(r, /BADDECLINE es1 b/);
});

test("an impl that declared every atom of a vector may only decline it as cmd:<command>", () => {
  const r = suite(BASE, [["a"], ["b", "echo-anchor", { env: { FAKE_FORCE_DECLINE: "alg:ES256" } }]],
    { floors: { a: "all", b: 0 } });
  assertFails(r, /BADDECLINE j1 b.*alg:ES256/);
});

test("S1.17 a declared atom the impl never answers a vector for is a dead profile", () => {
  const r = suite(BASE, [["a"], ["b", "echo-anchor", { declared: ["alg:ES256", "canon:jcs"] }]],
    { floors: { a: "all", b: 1 } });
  assertFails(r, /DEAD-PROFILE b alg:ES256/);
});

test("S1.18 an answered count below the floor is a breach and prints both numbers", () => {
  const r = suite(BASE, [["a"], ["b", "echo-anchor", { declared: ["alg:EdDSA", "canon:b64-strict", "canon:jcs"] }]],
    { floors: { a: "all", b: 5 } });
  assertFails(r, /FLOOR-BREACH b.*3 < 5/);
});

test("floors are lower bounds: answering more than the floor is fine", () => {
  const r = suite(BASE, [["a"], ["b", "echo-anchor", { declared: ["alg:EdDSA", "canon:b64-strict", "canon:jcs"] }]],
    { floors: { a: "all", b: 2 } });
  assert.deepEqual(r.failures, []);
});

test('"all" means answered equals total', () => {
  const r = suite(BASE, [["a"], ["b", "echo-anchor", { declared: ["alg:EdDSA", "canon:b64-strict", "canon:jcs"] }]],
    { floors: { a: "all", b: "all" } });
  assertFails(r, /FLOOR-BREACH b.*3 < all \(4\)/);
});

test("an impl that ran must have a floor entry", () => {
  assertFails(suite(BASE, TWO, { floors: { a: "all" } }), /FLOOR-KEYS .*b/);
});

test("a floor entry for an impl that did not run is not checked and not a failure", () => {
  const r = suite(BASE, TWO, { floors: { a: "all", b: "all", c: 3 } });
  assert.deepEqual(r.failures, []);
  // an entry that is malformed is still a malformed floors file, run or not
  assertFails(suite(BASE, TWO, { floors: { a: "all", b: "all", c: "most" } }), /BADFLOOR c/);
});

test("a required impl that did not run is a hard failure naming it", () => {
  assertFails(suite(BASE, TWO, { required: ["a", "b", "c"] }), /IMPL-MISSING c/);
  const none = suite(BASE, [["a"]], { required: ["a", "b"] });
  assertFails(none, /IMPL-MISSING b/);
  assert.equal(none.ok, false);
});

test("every required impl present is no failure, and no required list requires nothing", () => {
  assert.deepEqual(suite(BASE, TWO, { required: ["a", "b"] }).failures, []);
  assert.deepEqual(suite(BASE, TWO, { required: [] }).failures, []);
  assert.deepEqual(suite(BASE, TWO).failures, []);
});

test("REQUIRE_IMPLS is one comma separated list of impl names", () => {
  assert.deepEqual(requiredImpls({}), []);
  assert.deepEqual(requiredImpls({ REQUIRE_IMPLS: "" }), []);
  assert.deepEqual(requiredImpls({ REQUIRE_IMPLS: "go,ts,py" }), ["go", "ts", "py"]);
  assert.deepEqual(requiredImpls({ REQUIRE_IMPLS: " go , ts ,py," }), ["go", "ts", "py"]);
});

test("a floor must be \"all\" or a non-negative integer", () => {
  assertFails(suite(BASE, TWO, { floors: { a: "all", b: "most" } }), /BADFLOOR b/);
  assertFails(suite(BASE, TWO, { floors: { a: "all", b: -1 } }), /BADFLOOR b/);
  assertFails(suite(BASE, TWO, { floors: { a: "all", b: 1.5 } }), /BADFLOOR b/);
});

test("S1.19 a vector no impl is in scope for is an orphan", () => {
  const ed = ["alg:EdDSA", "canon:b64-strict", "canon:jcs"];
  const r = suite(BASE, [["a", "echo-anchor", { declared: ed }], ["b", "echo-anchor", { declared: ed }]],
    { floors: { a: 3, b: 3 } });
  assertFails(r, /ORPHAN es1/);
});

test("S1.20 an unspawnable impl is a hard failure, never a skip", () => {
  const dir = tempDir("vitni-harness-");
  writeFileSync(join(dir, "j1.json"), JSON.stringify(BASE[2]));
  const r = runSuite({
    impls: [{ name: "py", argv: ["/nonexistent/vitni-impl"], env: {} }],
    vectorsDir: dir, catalog: CATALOG, floors: { py: 0 },
  });
  assertFails(r, /IMPL-UNSPAWNABLE py/);
  assert.ok(r.failures.length > 0);
});

test("S1.21 two in-scope impls that disagree are both named, even when the first impl declined", () => {
  const r = suite(BASE, [["a"], ["b"], ["c", "different-answer"]]);
  assertFails(r, /DIVERGE j1 a vs c/);
  const first = suite(BASE, [["a", "echo-anchor", { declared: [] }], ["b"], ["c", "different-answer"]],
    { floors: { a: 0, b: "all", c: "all" } });
  assertFails(first, /DIVERGE j1 b vs c/);
});

test("S1.22 an error output without an anchor fails", () => {
  const r = suite([...BASE, vec("noanchor", "jcs", ["canon:jcs"], undefined)], TWO);
  assertFails(r, /NOANCHOR noanchor/);
});

test("an unanchored vector with a single witness is unwitnessed", () => {
  const lone = vec("lone", "jcs", ["canon:jcs"], undefined, { fake_output: { x: 1 } });
  const r = suite([...BASE, lone], [["a"], ["b", "echo-anchor", { declared: ["alg:EdDSA", "alg:ES256", "canon:b64-strict"] }]],
    { floors: { a: "all", b: 3 } });
  assertFails(r, /UNWITNESSED lone/);
});

test("an anchor mismatch is named", () => {
  const wrong = vec("wrong", "jcs", ["canon:jcs"], { canonical_hex: "31" }, { fake_output: { canonical_hex: "32" } });
  assertFails(suite([...BASE, wrong], TWO), /ANCHOR-FAIL wrong.*canonical_hex/);
});

test("output that is not strict UTF-8 is NON-UTF8-OUTPUT", () => {
  const r = suite(BASE, [["a"], ["b", "bad-utf8"]], { floors: { a: "all", b: 0 } });
  assertFails(r, /NON-UTF8-OUTPUT .*b=7bff7d/);
});

test("a declined command must be declined uniformly for every vector of that command", () => {
  const more = [...BASE, vec("j2", "jcs", ["canon:jcs"], { canonical_hex: "32" })];
  const r = suite(more, [["a"], ["b", "decline-one", { env: { FAKE_DECLINE_VECTOR: "j1" } }]],
    { floors: { a: "all", b: 3 } });
  assertFails(r, /NONUNIFORM b jcs.*1 of 2/);
});

test("declining a whole command with cmd:<command> is accepted when uniform", () => {
  const more = [...BASE, vec("j2", "jcs", ["canon:jcs"], { canonical_hex: "32" })];
  const r = suite(more, [["a"], ["b", "echo-anchor", { env: { FAKE_DECLINE_CMDS: "jcs" } }]],
    { floors: { a: "all", b: 3 } });
  assert.deepEqual(r.failures, []);
});

test("a declared non-gating atom is rejected", () => {
  assertFails(suite(BASE, [["a"], ["b", "declare-nongating"]]), /DECL-NONGATING b.*binding:mcp/);
});

test("an impl must answer or decline in scope: declaring an atom absent from profiles output", () => {
  // the harness reads the declaration from `profiles`, not from an env var it
  // controls: a fake declaring [] declines everything and is flagged as below floor
  const r = suite(BASE, [["a"], ["b", "echo-anchor", { declared: [] }]], { floors: { a: "all", b: "all" } });
  assertFails(r, /FLOOR-BREACH b/);
});

test("catalog validation: cmd: atoms, bad ids and duplicates are rejected", () => {
  const bad = { atoms: [
    { id: "cmd:jcs", section: "x", status: "stable", gating: true },
    { id: "Bad Id", section: "x", status: "stable", gating: true },
    { id: "alg:EdDSA", section: "x", status: "stable", gating: true },
    { id: "alg:EdDSA", section: "x", status: "stable", gating: true },
    { id: "canon:jcs", section: "x", status: "stable", gating: "yes" },
  ] };
  const r = suite(BASE, TWO, { catalog: bad });
  assertFails(r, /BADCATALOG cmd:jcs/);
  assertFails(r, /BADCATALOG Bad Id/);
  assertFails(r, /BADCATALOG alg:EdDSA.*duplicate/);
  assertFails(r, /BADCATALOG canon:jcs.*gating/);
});

test("S1.25 the report prints the vector count, computed from the directory", () => {
  const r = suite(BASE, TWO);
  const n = readdirSync(r.dir).filter((f) => f.endsWith(".json") && !f.startsWith("_")).length;
  const text = formatReport(r);
  assert.match(text, new RegExp(`^vectors: ${n}$`, "m"));
  assert.match(text, /^impls: a b$/m);
  assert.match(text, new RegExp(`^${n}/${n} passed\\.$`, "m"));
});

// The verify-batch drift guard: every structured verify vector, wrapped as a
// one-element batch, must give results[0] equal to that vector's verify anchor,
// for every impl that answers. The fake's FAKE_BATCH mode scripts what it prints:
// honest (the canonical anchor), drift (a different result) or silent (garbage).
const batchOn = (mode) => ["b", "echo-anchor", { env: { FAKE_BATCH: mode } }];

test("batch guard: honest impls answering the derived one-element batches pass", () => {
  const r = suite(BASE, [["a", "echo-anchor", { env: { FAKE_BATCH: "honest" } }], batchOn("honest")], { batchGuard: true });
  assert.deepEqual(r.failures, []);
});

test("batch guard: an impl whose batch element differs from its verify anchor is named", () => {
  const r = suite(BASE, [["a", "echo-anchor", { env: { FAKE_BATCH: "honest" } }], batchOn("drift")], { batchGuard: true });
  assertFails(r, /BATCH-DRIFT ed1 b/);
  assertFails(r, /BATCH-DRIFT es1 b/);
  assert.ok(!r.failures.some((l) => /BATCH-DRIFT \w+ a\b/.test(l)), "the honest impl is not named");
});

test("batch guard: a batch that exits non-zero or prints nothing is a failure, not a skip", () => {
  const r = suite(BASE, [["a", "echo-anchor", { env: { FAKE_BATCH: "honest" } }], batchOn("crash")], { batchGuard: true });
  assertFails(r, /BATCH-RUNERR ed1 b/);
  const s = suite(BASE, [["a", "echo-anchor", { env: { FAKE_BATCH: "honest" } }], batchOn("silent")], { batchGuard: true });
  assertFails(s, /BATCH-DRIFT ed1 b/);
});

test("batch guard: an impl that declines the whole verify-batch command is skipped, not failed", () => {
  const r = suite(BASE, [["a", "echo-anchor", { env: { FAKE_BATCH: "honest" } }],
    ["b", "echo-anchor", { env: { FAKE_BATCH: "honest", FAKE_DECLINE_CMDS: "verify-batch" } }]], { batchGuard: true });
  assert.deepEqual(r.failures, []);
});

test("batch guard: an impl that declines with any other profile is a failure", () => {
  const r = suite(BASE, [["a", "echo-anchor", { env: { FAKE_BATCH: "honest" } }], batchOn("decline-other")], { batchGuard: true });
  assertFails(r, /BATCH-DRIFT ed1 b/);
});

test("batch guard: a vector whose atom the impl does not declare is not asked of it", () => {
  const r = suite(BASE, [["a", "echo-anchor", { env: { FAKE_BATCH: "honest" } }],
    ["b", "echo-anchor", { declared: ["alg:EdDSA", "canon:b64-strict", "canon:jcs"], env: { FAKE_BATCH: "drift" } }]],
  { batchGuard: true, floors: { a: "all", b: 3 } });
  assertFails(r, /BATCH-DRIFT ed1 b/);
  assert.ok(!r.failures.some((l) => /BATCH-DRIFT es1 b/.test(l)), "es1 needs alg:ES256, which b does not declare");
});

test("batch guard: a suite with nothing to wrap is vacuous and fails", () => {
  const noVerify = BASE.filter((v) => v.command !== "verify").concat([
    vec("ed2", "jcs", ["alg:EdDSA", "alg:ES256", "canon:b64-strict"], { canonical_hex: "31" }),
  ]);
  const r = suite(noVerify, TWO, { batchGuard: true });
  assertFails(r, /BATCH-VACUOUS/);
});

test("batch guard: it is off unless asked for", () => {
  const r = suite(BASE, [["a"], ["b", "echo-anchor", { env: { FAKE_BATCH: "drift" } }]]);
  assert.deepEqual(r.failures, []);
});

test("the report names every failure line and the matrix", () => {
  const r = suite([...BASE, vec("typo", "jcs", ["alg:EdDSa"], { canonical_hex: "31" })], TWO);
  const text = formatReport(r);
  assert.match(text, /UNKNOWN-ATOM typo/);
  assert.match(text, /--- coverage ---/);
});

// The time limit on a verifier call. LIMIT_MS is long enough for an honest fake
// to answer on a loaded machine. A fake that hangs gives up by itself after 60 s,
// and MUST_RETURN_MS tells that apart from the harness stopping it.
const LIMIT_MS = 5000;
const MUST_RETURN_MS = 30_000;

// Two impls, one of which misbehaves on the call named by `on`. Every fake logs
// its calls, so a test can see what was spawned after that one.
function hangSuite(broken, how, on, { batchGuard, env = {} } = {}) {
  const log = join(tempDir("vitni-log-"), "calls");
  const impls = ["a", "b"].map((name) => [name, "echo-anchor", {
    env: { FAKE_NAME: name, FAKE_LOG: log, ...env, ...(name === broken ? { FAKE_HANG: how, FAKE_HANG_ON: on } : {}) },
  }]);
  const started = Date.now();
  const r = suite(BASE, impls, { batchGuard, limitMs: LIMIT_MS });
  return { ...r, ms: Date.now() - started, calls: readFileSync(log, "utf8").trim().split("\n") };
}

function assertStopped(r, impl, command, vector) {
  assert.equal(r.ok, false);
  assert.equal(r.failures.length, 1, `one line, nothing judged from a partial run:\n${r.failures.join("\n")}`);
  assert.match(r.failures[0], new RegExp(`^TIMEOUT ${impl} ${command} ${vector}: no answer within 5s \\(waited [0-9.]+ s\\); run stopped; `));
  assert.match(r.failures[0], /a process the verifier started may still be running; a uv cache lock is one known cause/);
  assert.match(r.failures[0], /: fake: hanging$/, "the head of what the verifier wrote to stderr");
  const waited = Number(r.failures[0].match(/\(waited ([0-9.]+) s\)/)[1]);
  assert.ok(waited >= LIMIT_MS / 1000 && waited < MUST_RETURN_MS / 1000, `waited ${waited} s`);
  assert.ok(r.ms < MUST_RETURN_MS, `returned after ${r.ms} ms`);
}

// d1 is judged, then b hangs on ed1. The two calls before it and `profiles` ran.
const UP_TO_ED1 = ["a profiles -", "b profiles -", "a digest d1", "b digest d1", "a verify ed1", "b verify ed1"];

function assertStoppedAtEd1(r) {
  assertStopped(r, "b", "verify", "ed1");
  assert.deepEqual(r.calls, UP_TO_ED1, "nothing is spawned after the call that hung");
  assert.equal(r.passed, 1);
  assert.match(formatReport(r), /^1\/4 passed\.$/m);
}

test("the limit on one verifier call is 120 s", () => {
  assert.equal(harness.SPAWN_LIMIT_MS, 120_000);
});

test("with no limitMs, every verifier call carries the limit and SIGKILL", () => {
  const calls = [];
  const restore = recordSpawns((call) => calls.push(call));
  try {
    const honest = ["a", "b"].map((n) => [n, "echo-anchor", { env: { FAKE_BATCH: "honest" } }]);
    assert.deepEqual(suite(BASE, honest, { batchGuard: true }).failures, []);
  } finally {
    restore();
  }
  assert.ok(calls.length > 0, "the recorder saw the calls");
  for (const seen of ["profiles", "jcs", "verify-batch"]) {
    assert.ok(calls.some((c) => c.args.at(-1) === seen), `no ${seen} call was recorded`);
  }
  for (const c of calls) {
    assert.equal(c.timeout, 120_000, c.args.join(" "));
    assert.equal(c.killSignal, "SIGKILL", c.args.join(" "));
  }
});

test("compare.mjs passes no limit of its own", () => {
  const log = join(tempDir("vitni-log-"), "spawns");
  const recorder = pathToFileURL(join(HERE, "test-fixtures", "spawn-recorder.mjs")).href;
  // GO_VERIFY is split on spaces, so no absolute path: compare.mjs runs its
  // verifiers from the repository root
  const fake = "node conformance/test-fixtures/fake-impl.mjs echo-anchor";
  const fakeCalls = join(dirname(log), "fake-calls");
  const r = spawnSync(process.execPath, ["--import", recorder, join(HERE, "compare.mjs")], {
    encoding: "utf8", timeout: MUST_RETURN_MS,
    // a declaration that is not a list stops the run after one call per impl
    env: { ...process.env, SPAWN_LOG: log, FAKE_DECLARED: "{}", FAKE_NAME: "fake", FAKE_LOG: fakeCalls, GO_VERIFY: fake, TS_VERIFY: fake, PY_VERIFY: "", REQUIRE_IMPLS: "" },
  });
  assert.equal(r.status, 1, r.stderr);
  assert.ok(existsSync(log), "the recorder saw the calls");
  const calls = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(calls.length, 2);
  assert.equal(readFileSync(fakeCalls, "utf8"), "fake profiles -\n".repeat(2), "the calls reached the fake");
  for (const c of calls) assert.deepEqual([c.timeout, c.killSignal], [120_000, "SIGKILL"]);
});

test("a vector call that never answers is a TIMEOUT and ends the run", () => {
  assertStoppedAtEd1(hangSuite("b", "sleep", "verify:ed1"));
});

test("a verifier that ignores SIGTERM is stopped at the limit all the same", () => {
  assertStoppedAtEd1(hangSuite("b", "trap", "verify:ed1"));
});

test("an exit 0 whose child still holds stdout is a TIMEOUT, not a pass", () => {
  assertStoppedAtEd1(hangSuite("b", "grandchild", "verify:ed1"));
});

test("a profiles call that never answers stops the run before the next impl is spawned", () => {
  const r = hangSuite("a", "sleep", "profiles");
  assertStopped(r, "a", "profiles", "-");
  assert.deepEqual(r.calls, ["a profiles -"]);
  assert.equal(r.passed, 0);
  assert.match(formatReport(r), /^0\/4 passed\.$/m);
});

test("a verify-batch call that never answers names its vector, and that vector is not counted", () => {
  const r = hangSuite("b", "sleep", "verify-batch:es1", { batchGuard: true, env: { FAKE_BATCH: "honest" } });
  assertStopped(r, "b", "verify-batch", "es1");
  assert.equal(r.calls.at(-1), "b verify-batch es1");
  assert.equal(r.passed, 3);
  assert.match(formatReport(r), /^3\/4 passed\.$/m);
});

// The batch phase has calls of its own after the one that hangs here.
test("a verify-batch timeout ends the run: no later batch call is made", () => {
  const r = hangSuite("a", "sleep", "verify-batch:ed1", { batchGuard: true, env: { FAKE_BATCH: "honest" } });
  assertStopped(r, "a", "verify-batch", "ed1");
  assert.equal(r.calls.at(-1), "a verify-batch ed1", "nothing is spawned after the call that hung");
});

// Only a timeout is a result of the run. Anything else thrown is a fault in the
// run itself and must not be turned into a report.
test("an error that is not a timeout escapes runSuite", () => {
  assert.throws(() => runSuite({ impls: [{ name: "a", argv: ["a\0b"], env: {} }], catalog: CATALOG, floors: { a: "all" } }), /null bytes/);
});

test("a limitMs that would not bound a call is refused", () => {
  for (const limitMs of [0, null, -1, Number.NaN, Number.POSITIVE_INFINITY, "5000"]) {
    assert.throws(() => suite(BASE, TWO, { limitMs }), /limitMs must be a finite number above 0/, `limitMs ${String(limitMs)}`);
  }
});

// A guard, true before there was any limit: it keeps the limit from being applied
// as something other than a limit.
test("guard: an answer that is slow but inside the limit passes", () => {
  const dir = tempDir("vitni-harness-");
  writeFileSync(join(dir, "j1.json"), JSON.stringify(BASE[2]));
  const slow = `Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500);
    console.log(process.argv.at(-1) === "profiles" ? '["canon:jcs"]' : '{"canonical_hex":"31"}');`;
  const r = runSuite({
    impls: [{ name: "a", argv: [process.execPath, "-e", slow], env: {} }],
    vectorsDir: dir, catalog: { atoms: [CATALOG.atoms.find((x) => x.id === "canon:jcs")] }, floors: { a: "all" }, limitMs: 10_000,
  });
  assert.deepEqual(r.failures, []);
  assert.equal(r.passed, 1);
});

test("a verifier killed by a signal is reported with the signal", () => {
  const r = hangSuite("b", "selfkill", "verify:ed1");
  assertFails(r, /^RUNERR ed1: a=ok b=killed by SIGKILL/);
  assert.equal(r.calls.at(-1), "b jcs j1", "an ordinary failure does not end the run");
});

test("more output than the harness buffers is named by its code, not as a spawn failure", () => {
  const r = hangSuite("b", "flood", "verify:ed1");
  assertFails(r, /^RUNERR ed1: a=ok b=ENOBUFS: spawnSync .+ ENOBUFS\b/);
  assert.ok(!r.failures.some((l) => /spawn:/.test(l)), r.failures.join("\n"));
});

test("a declaration that fails counts nothing as passed", () => {
  const r = suite(BASE, [["a"], ["b", "echo-anchor", { env: { FAKE_DECLARED: "{" } }]]);
  assertFails(r, /^DECL-INVALID b: profiles exit 1/);
  assert.equal(r.passed, 0);
  assert.match(formatReport(r), /^0\/4 passed\.$/m);
});

test("guard: two vectors under one name both count in a clean run", () => {
  const dir = tempDir("vitni-harness-");
  for (const file of ["j1", "j2"]) writeFileSync(join(dir, `${file}.json`), JSON.stringify(BASE[2]));
  const r = runSuite({
    impls: ["a", "b"].map((name) => ({ name, argv: [process.execPath, FAKE, "echo-anchor"], env: { FAKE_VECTORS: dir } })),
    vectorsDir: dir, catalog: { atoms: [CATALOG.atoms.find((x) => x.id === "canon:jcs")] }, floors: { a: "all", b: "all" },
  });
  assert.equal(r.total, 2);
  assert.equal(r.passed, 2);
});

// live.test.mjs calls the reference verifiers directly, without runSuite, so it
// has to carry the limit itself. Its other calls run compare.mjs, whose verifier
// calls are bounded by the harness: they name "compare.mjs" in the call. The
// functions to look for are the ones it imports from child_process, so the
// import has to be a single list of names.
test("every direct verifier call in live.test.mjs carries the limit and SIGKILL", () => {
  const source = readFileSync(join(HERE, "live.test.mjs"), "utf8");
  assert.equal(source.match(/["'](?:node:)?child_process["']/g)?.length, 1, "one way into child_process");
  const imported = source.match(/^import \{([^}]*)\} from "node:child_process";$/m);
  assert.ok(imported, "child_process is imported as a list of names");
  const names = imported[1].split(",").map((n) => n.trim().split(/\s+as\s+/).at(-1)).filter(Boolean);
  const calls = [...source.matchAll(new RegExp(`(?<![.\\w])(?:${names.join("|")})\\s*\\(`, "g"))].map((m) => {
    let depth = 0;
    for (let i = m.index; i < source.length; i++) {
      if (source[i] === "(") depth++;
      else if (source[i] === ")" && --depth === 0) return source.slice(m.index, i + 1);
    }
    return source.slice(m.index);
  });
  const direct = calls.filter((c) => !c.includes('"compare.mjs"'));
  assert.equal(direct.length, 2, `the two direct verifier calls:\n${direct.join("\n")}`);
  assert.ok(calls.length > direct.length, "the compare.mjs runs are told apart");
  assert.match(source, /^import \{[^}]*\bSPAWN_LIMIT_MS\b[^}]*\} from "\.\/harness\.mjs";$/m);
  for (const call of direct) {
    assert.match(call, /\btimeout: SPAWN_LIMIT_MS\b/, call);
    assert.match(call, /\bkillSignal: "SIGKILL"/, call);
  }
});

// The input of a call is a regular file on the verifier's stdin, so a verifier
// that leaves it unread (CONTRACT, "How the harness gives the input") changes
// nothing about the call. Big enough that no pipe buffer would hold it.
const PAD = "a".repeat(8 << 20);
const DECLINE = '{"error":"unsupported_profile","profile":"cmd:jcs"}';

// b ends its call for the vector `big` as `how` says, printing `line`, with stdin
// unread. a is honest.
function unreadSuite(how, line, { command = "jcs", anchor = { canonical_hex: "31" } } = {}) {
  const big = vec("big", command, ["canon:jcs"], anchor, { input: { n: "big", pad: PAD } });
  const env = { FAKE_UNREAD_ON: command, FAKE_UNREAD: how, FAKE_UNREAD_LINE: line };
  const others = BASE.filter((v) => v.command !== command);
  return suite([...others, big], [["a"], ["b", "echo-anchor", { env }]], { floors: { a: "all", b: 0 } });
}

test("unread stdin: a correct decline passes", () => {
  assert.deepEqual(unreadSuite("answer", DECLINE).failures, []);
});

test("unread stdin: a correct unsupported_command passes", () => {
  const r = unreadSuite("answer", '{"error":"unsupported_command"}', { command: "nope", anchor: { error: "unsupported_command" } });
  assert.deepEqual(r.failures, []);
});

test("unread stdin: a non-zero exit is reported as the exit, with stderr", () => {
  assertFails(unreadSuite("exit3", DECLINE), /^RUNERR big: a=ok b=exit 3: fake: rejected early$/);
});

test("unread stdin: a signal is reported as the signal", () => {
  assertFails(unreadSuite("selfkill", DECLINE), /^RUNERR big: a=ok b=killed by SIGKILL/);
});

test("unread stdin: a wrong answer still fails", () => {
  assertFails(unreadSuite("answer", '{"canonical_hex":"32"}'), /^DIVERGE big a vs b/);
});

test("unread stdin: a decline that is not the exact bytes is BADDECLINE", () => {
  assertFails(unreadSuite("answer", '{"profile":"cmd:jcs","error":"unsupported_profile"}'), /^BADDECLINE big b/);
});

test("unread stdin: a verify-batch decline passes", () => {
  const big = vec("big", "verify", ["canon:jcs"], { valid: true }, { input: { n: "big", pad: PAD } });
  const env = {
    FAKE_BATCH: "honest", FAKE_UNREAD_ON: "verify-batch", FAKE_UNREAD: "answer",
    FAKE_UNREAD_LINE: '{"error":"unsupported_profile","profile":"cmd:verify-batch"}',
  };
  const r = suite([...BASE, big], [["a", "echo-anchor", { env: { FAKE_BATCH: "honest" } }], ["b", "echo-anchor", { env }]], { batchGuard: true });
  assert.deepEqual(r.failures, []);
});

test("every call gives the verifier a regular file on stdin", () => {
  const log = join(tempDir("vitni-log-"), "stdin");
  const env = { FAKE_BATCH: "honest", FAKE_STDIN_LOG: log };
  const r = suite(BASE, [["a", "echo-anchor", { env }]], { batchGuard: true });
  assert.deepEqual(r.failures, []);
  const calls = readFileSync(log, "utf8").trim().split("\n");
  for (const sub of ["profiles", "jcs", "verify-batch"]) assert.ok(calls.some((c) => c.startsWith(`${sub} `)), `no ${sub} call`);
  assert.deepEqual(calls.filter((c) => !c.endsWith(" true")), []);
});

// The error arrives after the verifier has exited 0, so only the error says that
// the output is not the verifier's answer.
test("an error that comes with exit status 0 still fails the call", () => {
  const control = spawnSync(process.execPath, [FAKE, "echo-anchor", "profiles"], {
    env: { ...process.env, FAKE_HANG_ON: "profiles", FAKE_HANG: "late-flood" }, maxBuffer: 64 * 1024 * 1024, timeout: MUST_RETURN_MS,
  });
  assert.deepEqual([control.status, control.error?.code], [0, "ENOBUFS"], "control: exit 0 and an error");
  const r = hangSuite("b", "late-flood", "verify:ed1");
  assertFails(r, /^RUNERR ed1: a=ok b=ENOBUFS: /);
});

// Runs `run` with the temporary directory pointed at `dir`.
function withTmpdir(dir, run) {
  const before = process.env.TMPDIR;
  process.env.TMPDIR = dir;
  try {
    return run();
  } finally {
    if (before === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = before;
  }
}

// A runSuite over the BASE vectors whose temporary directory is its own, and what
// is in that directory afterwards.
function leftAfter(impls, options = {}) {
  const vectorsDir = tempDir("vitni-harness-");
  for (const v of BASE) writeFileSync(join(vectorsDir, `${v.name}.json`), JSON.stringify(v));
  const own = tempDir("vitni-own-");
  const list = impls.map(([name, env = {}, argv]) => ({
    name, argv: argv ?? [process.execPath, FAKE, "echo-anchor"], env: { FAKE_VECTORS: vectorsDir, ...env },
  }));
  let result, error;
  withTmpdir(own, () => {
    try {
      result = runSuite({ impls: list, vectorsDir, catalog: CATALOG, floors: Object.fromEntries(list.map((i) => [i.name, "all"])), ...options });
    } catch (e) {
      error = e;
    }
  });
  return { result, error, left: readdirSync(own) };
}

test("a run leaves nothing in the temporary directory", () => {
  const { result, left } = leftAfter([["a"], ["b"]]);
  assert.deepEqual(result.failures, []);
  assert.deepEqual(left, []);
});

test("a run that a timeout ends leaves nothing in the temporary directory", () => {
  const { result, left } = leftAfter([["a", { FAKE_HANG_ON: "verify:ed1", FAKE_HANG: "sleep" }]], { limitMs: LIMIT_MS });
  assert.match(result.failures.join("\n"), /^TIMEOUT a verify ed1/);
  assert.deepEqual(left, []);
});

test("a run that throws leaves nothing in the temporary directory", () => {
  const { error, left } = leftAfter([["a", {}, ["a\0b"]]]);
  assert.match(String(error), /null bytes/);
  assert.deepEqual(left, []);
});

test("an input that cannot be written ends the run and names why", () => {
  const missing = join(tempDir("vitni-own-"), "missing");
  const { dir } = suite(BASE, TWO);
  const impls = [{ name: "a", argv: [process.execPath, FAKE, "echo-anchor"], env: { FAKE_VECTORS: dir } }];
  withTmpdir(missing, () => {
    assert.throws(() => runSuite({ impls, vectorsDir: dir, catalog: CATALOG, floors: { a: "all" } }),
      /cannot write the verifier's input under .*missing.*ENOENT/);
  });
});

// A new descriptor takes the lowest free number, so one left open by a run
// moves this.
function lowestFreeFd() {
  const fd = openSync(devNull, "r");
  closeSync(fd);
  return fd;
}

test("a run leaves no file descriptor open", () => {
  const before = lowestFreeFd();
  const { result } = leftAfter([["a"], ["b"]]);
  assert.deepEqual(result.failures, []);
  assert.equal(lowestFreeFd(), before);
});

test("a run that a timeout ends leaves no file descriptor open", () => {
  const before = lowestFreeFd();
  const { result } = leftAfter([["a", { FAKE_HANG_ON: "verify:ed1", FAKE_HANG: "sleep" }]], { limitMs: LIMIT_MS });
  assert.match(result.failures.join("\n"), /^TIMEOUT a verify ed1/);
  assert.equal(lowestFreeFd(), before);
});

test("a run that throws leaves no file descriptor open", () => {
  const before = lowestFreeFd();
  const { error } = leftAfter([["a", {}, ["a\0b"]]]);
  assert.match(String(error), /null bytes/);
  assert.equal(lowestFreeFd(), before);
});
