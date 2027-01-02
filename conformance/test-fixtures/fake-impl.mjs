#!/usr/bin/env node
// A scriptable fake verifier for the harness self-tests. It is test
// infrastructure: it answers a vector by echoing the vector's anchor, found by
// matching the exact stdin bytes it receives.
//
//   node fake-impl.mjs <mode> <subcommand>
//
// Configuration (environment, per spawned impl):
//   FAKE_VECTORS         directory of vector files the fake can answer
//   FAKE_DECLARED        JSON array: the atoms `profiles` declares
//                        (default: every gating atom of test-fixtures/catalog.json)
//   FAKE_DECLINE_CMDS    comma list: commands declined with cmd:<command>
//   FAKE_DECLINE_VECTOR  one vector name declined with cmd:<its command> only
//   FAKE_FORCE_DECLINE   an atom: every vector is declined naming it, in scope or not
//   FAKE_BATCH           how it answers verify-batch (see below); unset: not scripted
//   FAKE_HANG_ON         the one call that misbehaves: <subcommand>, or
//                        <subcommand>:<vector name> (`profiles` has no vector)
//   FAKE_HANG            how that call misbehaves. The modes that hang first
//                        write "fake: hanging" to stderr, and end by themselves
//                        (sleep and trap after 60 s, the grandchild's child
//                        after 15 s), so a harness with no limit still finishes:
//                          sleep       never answers, then exits 9
//                          trap        the same, ignoring SIGTERM
//                          grandchild  answers and exits 0, leaving a child that
//                                      holds stdout open
//                          selfkill    kills itself with SIGKILL
//                          flood       prints more than the harness buffers
//                          late-flood  exits 0, leaving a child that prints more
//                                      than the harness buffers once this one
//                                      is gone
//   FAKE_UNREAD_ON       the one subcommand answered without reading stdin
//   FAKE_UNREAD_LINE     what that call prints
//   FAKE_UNREAD          how it ends after printing:
//                          answer      exits 0
//                          exit3       writes to stderr and exits 3
//                          selfkill    kills itself with SIGKILL
//   FAKE_STDIN_LOG       append "<subcommand> <stdin is a regular file>" per call
//   FAKE_NAME, FAKE_LOG  append "<name> <subcommand> <vector|->" to FAKE_LOG per call
//
// Modes:
//   echo-anchor        honest: answers in-scope vectors, declines out-of-scope
//                      ones with unsupported_profile
//   silent-answer      answers every vector, in scope or not
//   silent-skip        prints nothing for an out-of-scope vector
//   wrong-profile      declines out-of-scope vectors naming an atom that is not missing
//   no-profile-member  declines out-of-scope vectors without a `profile` member
//   extra-member       declines with an extra member next to `profile`
//   decline-one        honest, plus FAKE_DECLINE_VECTOR declined with cmd:
//   declare-unknown    `profiles` declares an atom the catalog does not list
//   declare-nongating  `profiles` declares a non-gating atom
//   crash              every vector exits 3 (profiles still works)
//   bad-utf8           answers with an invalid UTF-8 byte
//   different-answer   answers with the anchor plus one extra member (bytes differ)
//
// A vector may carry `fake_output` (any JSON value) which an answering fake
// prints instead of the anchor; with neither, the fake prints invalid_input.
import { appendFileSync, fstatSync, readFileSync, readdirSync, writeSync } from "node:fs";
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const [mode, sub] = process.argv.slice(2);
const DEFAULT_DECLARED = ["alg:ES256", "alg:EdDSA", "canon:b64-strict", "canon:jcs"];
const declared = process.env.FAKE_DECLARED ? JSON.parse(process.env.FAKE_DECLARED) : DEFAULT_DECLARED;

function out(text) { process.stdout.write(text + "\n"); }

if (process.env.FAKE_STDIN_LOG) appendFileSync(process.env.FAKE_STDIN_LOG, `${sub} ${fstatSync(0).isFile()}\n`);

// For late-flood: waits until the process argv[1] has exited and been reaped, so
// that its status 0 is already recorded when the output overflows.
const LATE_FLOOD = `
  const parent = Number(process.argv[1]);
  const give_up = Date.now() + 15000;
  process.stdout.on("error", () => process.exit(0));
  (function wait() {
    try { process.kill(parent, 0); } catch { return process.stdout.write(Buffer.alloc(65 * 1024 * 1024, "x")); }
    if (Date.now() < give_up) setTimeout(wait, 5);
  })();`;

// Called once per run, as soon as the fake knows which call it is serving.
// Returns when the fake should go on and answer honestly.
const HANG_MS = 60_000;
const GRANDCHILD_MS = 15_000;   // only has to outlive the limit the tests set
async function called(vector) {
  if (process.env.FAKE_LOG) {
    appendFileSync(process.env.FAKE_LOG, `${process.env.FAKE_NAME} ${sub} ${vector ?? "-"}\n`);
  }
  if (process.env.FAKE_HANG_ON !== (vector === undefined ? sub : `${sub}:${vector}`)) return;
  const how = process.env.FAKE_HANG;
  if (how === "selfkill") process.kill(process.pid, "SIGKILL");
  if (how === "flood") {
    await new Promise((done) => process.stdout.write(Buffer.alloc(65 * 1024 * 1024, "x"), done));
    process.exit(0);
  }
  if (how === "late-flood") {
    spawn(process.execPath, ["-e", LATE_FLOOD, String(process.pid)], { stdio: ["ignore", "inherit", "ignore"] }).unref();
    process.exit(0);
  }
  writeSync(2, "fake: hanging\n");
  if (how === "grandchild") {
    spawn(process.execPath, ["-e", `setTimeout(() => {}, ${GRANDCHILD_MS})`], { stdio: ["ignore", "inherit", "inherit"] }).unref();
    return;
  }
  if (how === "trap") process.on("SIGTERM", () => {});
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, HANG_MS);
  process.exit(9);
}

if (sub === "profiles") {
  await called();
  const list = [...declared];
  if (mode === "declare-unknown") list.push("alg:Nope");
  if (mode === "declare-nongating") list.push("binding:mcp");
  out(JSON.stringify(list.sort()));
  process.exit(0);
}

// Ahead of the read: this call never touches stdin. writeSync, so the line is
// out before the process ends.
if (process.env.FAKE_UNREAD_ON === sub) {
  const how = process.env.FAKE_UNREAD;
  writeSync(1, process.env.FAKE_UNREAD_LINE + "\n");
  if (how === "exit3") { writeSync(2, "fake: rejected early\n"); process.exit(3); }
  if (how === "selfkill") process.kill(process.pid, "SIGKILL");
  process.exit(0);
}

const stdin = readFileSync(0);
function stdinBytes(v) {
  if (v.input_raw_b64 !== undefined) return Buffer.from(v.input_raw_b64, "base64");
  if (v.input_raw !== undefined) return Buffer.from(v.input_raw, "utf8");
  return Buffer.from(JSON.stringify(v.input), "utf8");
}
// verify-batch, scripted by FAKE_BATCH (the harness's drift guard asks it for
// derived one-element batches no vector file carries). The question is matched
// to a verify vector by its input and answered from that vector's anchor:
//   honest         {"results":[<the anchor, keys sorted>]}
//   drift          the same with one extra member (the bytes differ)
//   silent         {"results":[]}
//   decline-other  an exact decline naming a profile other than cmd:verify-batch
//   crash          exits 3
if (sub === "verify-batch" && process.env.FAKE_BATCH) {
  const batchMode = process.env.FAKE_BATCH;
  if ((process.env.FAKE_DECLINE_CMDS ?? "").split(",").includes(sub)) {
    out(JSON.stringify({ error: "unsupported_profile", profile: `cmd:${sub}` }));
    process.exit(0);
  }
  if (batchMode === "crash") { process.stderr.write("boom\n"); process.exit(3); }
  if (batchMode === "decline-other") { out(JSON.stringify({ error: "unsupported_profile", profile: "canon:jcs" })); process.exit(0); }
  if (batchMode === "silent") { out(JSON.stringify({ results: [] })); process.exit(0); }
  const sorted = (o) => Object.fromEntries(Object.entries(o).sort(([a], [b]) => (a < b ? -1 : 1)));
  const question = JSON.stringify(JSON.parse(stdin.toString("utf8")).questions[0]);
  for (const f of readdirSync(process.env.FAKE_VECTORS)) {
    if (!f.endsWith(".json") || f.startsWith("_")) continue;
    const v = JSON.parse(readFileSync(join(process.env.FAKE_VECTORS, f), "utf8"));
    if (v.command === "verify" && v.input !== undefined && JSON.stringify(v.input) === question) {
      await called(v.name);
      out(JSON.stringify({ results: [sorted(batchMode === "drift" ? { ...v.anchor, extra: 1 } : v.anchor)] }));
      process.exit(0);
    }
  }
  out(JSON.stringify({ error: "invalid_input" }));
  process.exit(0);
}

let vec = null;
for (const f of readdirSync(process.env.FAKE_VECTORS)) {
  if (!f.endsWith(".json") || f.startsWith("_")) continue;
  const v = JSON.parse(readFileSync(join(process.env.FAKE_VECTORS, f), "utf8"));
  if (v.command === sub && stdinBytes(v).equals(stdin)) { vec = v; break; }
}
if (vec === null) { out(JSON.stringify({ error: "invalid_input" })); process.exit(0); }
await called(vec.name);

if (mode === "crash") { process.stderr.write("boom\n"); process.exit(3); }
if (mode === "bad-utf8") { process.stdout.write(Buffer.from([0x7b, 0xff, 0x7d, 0x0a])); process.exit(0); }

const gating = new Set(JSON.parse(readFileSync(join(HERE, "catalog.json"), "utf8")).atoms
  .filter((a) => a.gating).map((a) => a.id));
const missing = (vec.profiles ?? []).filter((a) => gating.has(a) && !declared.includes(a));
const declinedCmd = (process.env.FAKE_DECLINE_CMDS ?? "").split(",").filter(Boolean).includes(sub)
  || (mode === "decline-one" && process.env.FAKE_DECLINE_VECTOR === vec.name);

function decline(profile) { out(JSON.stringify({ error: "unsupported_profile", profile })); process.exit(0); }
function answer() {
  const body = vec.fake_output ?? vec.anchor ?? { error: "invalid_input" };
  out(JSON.stringify(mode === "different-answer" ? { ...body, extra: 1 } : body));
  process.exit(0);
}

if (process.env.FAKE_FORCE_DECLINE) decline(process.env.FAKE_FORCE_DECLINE);
if (mode === "silent-answer") answer();
if (declinedCmd) decline(`cmd:${sub}`);
if (missing.length > 0) {
  if (mode === "silent-skip") process.exit(0);
  if (mode === "wrong-profile") decline("binding:local");
  if (mode === "no-profile-member") { out(JSON.stringify({ error: "unsupported_profile" })); process.exit(0); }
  if (mode === "extra-member") { out(JSON.stringify({ error: "unsupported_profile", note: "x", profile: missing[0] })); process.exit(0); }
  decline(missing[0]);
}
answer();
