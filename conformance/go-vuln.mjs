// The daily look for known vulnerabilities, run by .github/workflows/go-vuln.yml.
//
//   node conformance/go-vuln.mjs scan
//     govulncheck on the tree with its pin, and on the latest published Go
//     release with that tag's source and the Go version read from its binary
//     (a pull request run judges the tree only). Writes go-vuln.json once every
//     subject is judged, then exits 1 if the code reaches any advisory.
//   node conformance/go-vuln.mjs report
//     Keeps the tracking issue in step with the go-vuln.json named by RESULT_FILE.
//
// A scan counts only if it demonstrably ran; everything else is a failure and
// never "clean". Node built-ins only.
import { execFile, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const RESULT = "go-vuln.json";
const DATABASE = "https://vuln.go.dev";
const PACKAGE = "./cmd/vitni-verify";
const ADVISORY = /^GO-\d{4}-\d{4,}$/;
const VERSION = /^\d+\.\d+\.\d+$/;
const GO_TAG = /^go\/v(\d+)\.(\d+)\.(\d+)$/;
const DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const BOT = "github-actions[bot]";
const MARKER = /<!-- go-vuln: ([^\r\n]*) -->/;
const TITLE = "Go vulnerability scan: advisories need action";
const HELP = "See CONTRIBUTING.md, 'Vulnerability scan'.";

const oneLine = (text) => String(text).replace(/\s+/g, " ").trim();

// govulncheck -format json prints one JSON object after another, not one per
// line. Anything else in the stream, or an object cut short, is refused.
export function parseStream(text) {
  const bad = () => new Error("the output is not a stream of JSON objects");
  const found = [];
  let depth = 0;
  let start = 0;
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === "\\") i++;
      else if (c === '"') quoted = false;
    } else if (depth === 0) {
      if (c === "{") {
        depth = 1;
        start = i;
      } else if (!/\s/.test(c)) throw bad();
    } else if (c === '"') quoted = true;
    else if (c === "{") depth++;
    else if (c === "}" && --depth === 0) found.push(JSON.parse(text.slice(start, i + 1)));
  }
  if (depth !== 0) throw bad();
  return found;
}

// The verdict of one govulncheck run, or a throw. Exit code first: govulncheck
// exits 0 with findings in JSON mode, so anything else means it did not finish.
export function judge({ status, stdout, stderr }, toolchain) {
  if (status !== 0) throw new Error(`govulncheck exited ${status}: ${oneLine(stderr)}`);
  const messages = parseStream(stdout);
  const config = messages.find((m) => m.config)?.config;
  if (!config) throw new Error("govulncheck printed no config message");
  const expected = { go_version: `go${toolchain}`, scan_mode: "source", scan_level: "symbol", db: DATABASE };
  for (const [key, value] of Object.entries(expected)) {
    if (config[key] !== value) throw new Error(`govulncheck ran with ${key} '${config[key]}', expected '${value}'`);
  }
  if (!messages.some((m) => m.osv)) throw new Error("govulncheck read no advisory from the database, so it looked at nothing");
  if (!messages.some((m) => m.SBOM)) throw new Error("govulncheck printed no SBOM, so it loaded no code");

  const reachable = new Map();
  for (const { finding } of messages.filter((m) => m.finding)) {
    if (!ADVISORY.test(finding.osv)) throw new Error(`a finding has no usable advisory id: '${oneLine(finding.osv)}'`);
    if (!Array.isArray(finding.trace) || !finding.trace[0]) throw new Error(`the finding of ${finding.osv} has no trace`);
    // A called function in the first frame is govulncheck's "your code reaches it".
    reachable.set(finding.osv, reachable.get(finding.osv) || Boolean(finding.trace[0].function));
  }
  return {
    db_last_modified: config.db_last_modified,
    advisories: [...reachable].sort(([a], [b]) => (a < b ? -1 : 1)).map(([id, hit]) => ({ id, reachable: hit })),
  };
}

// The highest published go/v release that ships a linux/amd64 binary.
export function publishedRelease(releases) {
  const found = [];
  for (const release of releases) {
    const version = release.tag_name.match(GO_TAG)?.slice(1);
    if (!version || release.draft) continue;
    const asset = `vitni-verify_${version.join(".")}_linux_amd64`;
    if (release.assets.some((a) => a.name === asset)) found.push({ version: version.map(Number), tag: release.tag_name, asset });
  }
  found.sort((a, b) => b.version[0] - a.version[0] || b.version[1] - a.version[1] || b.version[2] - a.version[2]);
  if (!found.length) throw new Error("no go/v* release has a linux/amd64 asset, so there is no published binary to judge");
  return { tag: found[0].tag, asset: found[0].asset };
}

// The environment of go and govulncheck: the caller's, minus every Go setting
// that could change what is judged, plus the released target.
function scanEnv(env, settings) {
  const kept = Object.entries(env).filter(([k]) => !/^C?GO/.test(k) || ["GOCACHE", "GOMODCACHE", "GOPATH"].includes(k));
  return {
    ...Object.fromEntries(kept),
    GOENV: "off", GOWORK: "off", GOFLAGS: "", CGO_ENABLED: "0", GOOS: "linux", GOARCH: "amd64",
    ...settings,
  };
}

function ran(io, cmd, args, opts) {
  const result = io.run(cmd, args, opts);
  if (result.status !== 0) throw new Error(`${cmd} ${args[0]} exited ${result.status}: ${oneLine(result.stderr)}`);
  return result.stdout;
}

// govulncheck fails to load packages when the `go` on PATH is older than the
// toolchain it scans, whatever GOTOOLCHAIN says. So the subject's own bin goes
// first.
function scanSubject(name, toolchain, cwd, env, io) {
  const goroot = ran(io, "go", ["env", "GOROOT"], { cwd, env: scanEnv(env, { GOTOOLCHAIN: `go${toolchain}` }) }).trim();
  if (!goroot.startsWith("/")) throw new Error(`go env GOROOT names no directory for go${toolchain}: '${goroot}'`);
  const verdict = judge(io.run("govulncheck", ["-format", "json", PACKAGE], {
    cwd, env: scanEnv(env, { GOTOOLCHAIN: "local", PATH: `${goroot}/bin:${env.PATH}` }),
  }), toolchain);
  io.log(`${name}: go${toolchain}, database ${DATABASE} of ${verdict.db_last_modified}, ${verdict.advisories.length} advisories`);
  for (const a of verdict.advisories) io.log(`${name}: ${a.id} ${a.reachable ? "reachable" : "not reachable"}`);
  return { toolchain, ...verdict };
}

const named = async (name, work) => {
  try {
    return await work();
  } catch (e) {
    throw new Error(`${name} was not judged: ${e.message}`);
  }
};

async function judgeTree(env, io) {
  const pin = readFileSync(join(ROOT, "go", "release-toolchain"), "utf8").trim();
  if (!VERSION.test(pin)) throw new Error("go/release-toolchain must hold one line, X.Y.Z");
  return scanSubject("tree", pin, join(ROOT, "go"), env, io);
}

async function judgePublished(env, io) {
  const repo = env.GITHUB_REPOSITORY;
  const releases = [];
  for (let page = 1; ; page++) {
    const batch = await io.api("GET", `repos/${repo}/releases?per_page=100&page=${page}`);
    releases.push(...batch);
    if (batch.length < 100) break;
  }
  const { tag, asset } = publishedRelease(releases);
  const dir = mkdtempSync(join(tmpdir(), "vitni-vuln-"));
  try {
    ran(io, "gh", ["release", "download", tag, "--repo", repo, "--pattern", asset, "--dir", dir], { env });
    const printed = ran(io, "go", ["version", join(dir, asset)], { env: scanEnv(env, { GOTOOLCHAIN: "local" }) });
    const toolchain = printed.match(/: go(\d+\.\d+\.\d+)\s*$/)?.[1];
    if (!toolchain) throw new Error(`cannot read a Go version from ${asset} of ${tag}: '${oneLine(printed)}'`);
    io.log(`published: ${asset} of ${tag} was built with go${toolchain}`);
    const tar = join(dir, "src.tar");
    try {
      ran(io, "git", ["archive", "--format=tar", `--output=${tar}`, `refs/tags/${tag}`, "go"], { cwd: ROOT, env });
    } catch (e) {
      throw new Error(`${e.message}. The checkout needs the tag: fetch-depth: 0 in the workflow, git fetch --tags locally.`);
    }
    ran(io, "tar", ["-xf", tar, "-C", dir], { env });
    return { tag, ...scanSubject("published", toolchain, join(dir, "go"), env, io) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// The verdict of every subject, or a throw. A pull request judges the tree
// only, or the one that fixes the pin would stay red until it was released.
export async function scan(env, io) {
  const subjects = { tree: await named("tree", () => judgeTree(env, io)) };
  if (env.EVENT !== "pull_request") subjects.published = await named("published", () => judgePublished(env, io));
  return { subjects };
}

// The scan result as the report job accepts it: both subjects judged, and
// nothing in it that is not an id, a version, a tag or a date.
function accepted(text) {
  const { subjects } = JSON.parse(text);
  if (Object.keys(subjects).sort().join() !== "published,tree") throw new Error("it does not hold exactly the tree and the published release");
  for (const [name, s] of Object.entries(subjects)) {
    if (!VERSION.test(s.toolchain)) throw new Error(`${name} names no Go version`);
    if (!DATE.test(s.db_last_modified)) throw new Error(`${name} names no database date`);
    if (!Array.isArray(s.advisories) || !s.advisories.every((a) => ADVISORY.test(a.id) && typeof a.reachable === "boolean")) {
      throw new Error(`${name} has no well-formed advisory list`);
    }
  }
  if (!GO_TAG.test(subjects.published.tag)) throw new Error("published names no Go release tag");
  return subjects;
}

// What the issue is about: what was judged and what was found there. A new
// published tag or Go version is a change too, or the description would keep
// naming the old one.
const listOf = (subjects) => Object.entries(subjects)
  .flatMap(([name, s]) => [
    `${[name, s.tag, `go${s.toolchain}`].filter(Boolean).join("@")}`,
    ...s.advisories.map((a) => `${name}:${a.id}:${a.reachable ? "yes" : "no"}`),
  ])
  .sort().join(",");

function describe(subjects, runUrl) {
  const lines = Object.entries(subjects).flatMap(([name, s]) => [
    "",
    `**${name === "tree" ? "`main` with its pin" : `the published release \`${s.tag}\``}**, go${s.toolchain}, database of ${s.db_last_modified}`,
    "",
    ...(s.advisories.length
      ? s.advisories.map((a) => `- [${a.id}](https://pkg.go.dev/vuln/${a.id}): ${a.reachable ? "reachable" : "not reachable"}`)
      : ["- none"]),
  ]);
  return [
    `<!-- go-vuln: ${listOf(subjects)} -->`,
    "The daily scan found advisories for the Go of `vitni-verify`.",
    ...lines,
    "",
    "A reachable advisory fails every scan until a `fix` release is built with a Go that has the fix. For an unreachable one on `main`, move `go/release-toolchain` in a `ci` commit, which releases nothing.",
    "",
    `The workflow keeps this issue up to date and closes it when nothing needs action. Closing it by hand acknowledges what it lists. ${HELP}`,
    "",
    `Last change from ${runUrl}`,
  ].join("\n");
}

async function trackingIssue(repo, api) {
  const marked = [];
  for (let page = 1; ; page++) {
    const batch = await api("GET", `repos/${repo}/issues?state=all&per_page=100&page=${page}`);
    if (!Array.isArray(batch)) throw new Error("the API did not answer with a list of issues");
    // Anyone can write the marker, so the author decides whose issue it is.
    marked.push(...batch.filter((i) => !i.pull_request && i.user?.login === BOT && MARKER.test(i.body ?? "")));
    if (batch.length < 100) break;
  }
  return marked.find((i) => i.state === "open")
    ?? marked.sort((a, b) => String(b.closed_at).localeCompare(String(a.closed_at)))[0];
}

export async function report(env, { api, log, read }) {
  const repo = env.GITHUB_REPOSITORY;
  if (!env.ASSIGNEE) throw new Error("set ASSIGNEE to the login the tracking issue is assigned to");
  let subjects;
  try {
    subjects = accepted(read());
  } catch (e) {
    throw new Error(`the scan result cannot be used (${e.message}), so the tracking issue is unchanged. Look at the scan job.`);
  }
  // Any advisory on main is worth a pin bump; on what users already run, only a
  // reachable one is.
  const actionable = subjects.tree.advisories.length > 0 || subjects.published.advisories.some((a) => a.reachable);
  const issue = await trackingIssue(repo, api);
  const open = issue?.state === "open";
  const same = issue && issue.body.match(MARKER)[1] === listOf(subjects);
  const comment = (text) => api("POST", `repos/${repo}/issues/${issue.number}/comments`, { body: `${text} Run: ${env.RUN_URL}` });
  const patch = (fields) => api("PATCH", `repos/${repo}/issues/${issue.number}`, fields);

  if (!actionable) {
    if (!open) return log("nothing needs action and no tracking issue is open");
    await comment("Nothing needs action any more: `main` has no advisory and the published binary reaches none.");
    await patch({ state: "closed", state_reason: "completed" });
    return log(`closed issue ${issue.number}`);
  }
  if (open) {
    if (same) return log(`issue ${issue.number} is up to date`);
    // The comment goes first: once the body is new, a later run sees no change.
    await comment("What was judged or found changed, see the description.");
    await patch({ body: describe(subjects, env.RUN_URL) });
    return log(`updated issue ${issue.number}`);
  }
  if (issue && same) {
    const closer = (await api("GET", `repos/${repo}/issues/${issue.number}`)).closed_by?.login;
    if (!closer) throw new Error(`cannot tell who closed issue ${issue.number}, so nothing is changed`);
    if (closer !== BOT) return log(`issue ${issue.number} was closed by ${closer} with this list, so it stays closed`);
  }
  const made = await api("POST", `repos/${repo}/issues`, { title: TITLE, body: describe(subjects, env.RUN_URL), assignees: [env.ASSIGNEE] });
  // The API drops a login it cannot assign and still answers with success.
  if (!made.assignees?.some((a) => a.login === env.ASSIGNEE)) {
    throw new Error(`issue ${made.number} was opened but could not be assigned to '${env.ASSIGNEE}'. Assign it by hand and fix ASSIGNEE.`);
  }
  log(`opened issue ${made.number}`);
}

const ghApi = (method, path, body) => new Promise((resolve, reject) => {
  const args = ["api", "--method", method, path, ...(body ? ["--input", "-"] : [])];
  const child = execFile("gh", args, { timeout: 30_000, maxBuffer: 64 * 1024 * 1024 }, (error, stdout, stderr) => {
    if (error) return reject(new Error(`${method} ${path}: ${stderr.trim() || error.message}`));
    try {
      resolve(JSON.parse(stdout));
    } catch {
      reject(new Error(`${method} ${path}: the answer is not JSON`));
    }
  });
  child.stdin.end(body ? JSON.stringify(body) : undefined);
});

const runCommand = (cmd, args, { cwd, env }) => {
  const r = spawnSync(cmd, args, { cwd, env, encoding: "utf8", timeout: 10 * 60_000, maxBuffer: 256 * 1024 * 1024 });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.error ? r.error.message : r.stderr };
};

async function main(command) {
  if (command === "scan") {
    rmSync(RESULT, { force: true });
    const result = await scan(process.env, { api: ghApi, run: runCommand, log: console.log });
    writeFileSync(RESULT, `${JSON.stringify(result, null, 2)}\n`);
    const reached = Object.entries(result.subjects)
      .flatMap(([name, s]) => s.advisories.filter((a) => a.reachable).map((a) => `${name} ${a.id}`));
    if (reached.length) {
      throw new Error(`the code reaches known vulnerabilities: ${reached.join(", ")}. The fix is a \`fix\` release built with a Go that has the fix. ${HELP}`);
    }
    console.log("the code reaches no known vulnerability");
  } else if (command === "report") {
    await report(process.env, { api: ghApi, log: console.log, read: () => readFileSync(process.env.RESULT_FILE, "utf8") });
  } else {
    throw new Error(`usage: go-vuln.mjs scan|report, got '${command ?? ""}'`);
  }
}

// realpath on both sides: a mismatch here would exit 0 having judged nothing.
if (realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  main(process.argv[2]).catch((e) => {
    console.log(`::error::${oneLine(e.message)}`);
    process.exitCode = 1;
  });
}
