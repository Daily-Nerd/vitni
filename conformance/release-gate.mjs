// The two decisions of .github/workflows/release.yml that are about publishing.
//
//   node conformance/release-gate.mjs gate
//     Which commit may be published. It must be on main and its newest push
//     run of conformance.yml must have ended in success. Writes npm_sha and
//     go_sha; every later job checks out those and nothing else.
//   node conformance/release-gate.mjs complete
//     Whether everything the run was asked to publish was published.
//
// Both fail closed: what is not positively recognised stops the run. Node
// built-ins only; the API is read through `gh api`, GET only.
import { execFile } from "node:child_process";
import { appendFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

const RETRY_MS = 15_000;
export const DEADLINE_MS = 20 * 60_000;
const SHA = /^[0-9a-f]{40}$/;
const RECOVERY = "See CONTRIBUTING.md, 'When the release gate stops a release'.";

// An answer the gate will not get past by asking again.
class Refused extends Error {}

const oneLine = (text) => String(text).replace(/\s+/g, " ").trim();

// Ask again every 15 seconds while `look` cannot say, until the deadline that
// the whole gate shares.
async function until(what, look, deadline, { now, sleep, log }) {
  for (;;) {
    let seen;
    try {
      const answer = await look();
      if (answer.done !== undefined) return answer.done;
      seen = answer.waiting;
    } catch (e) {
      if (e instanceof Refused) throw e;
      seen = `API error: ${oneLine(e.message)}`;
    }
    if (now() >= deadline) {
      throw new Refused(`${what}: no verdict after 20 minutes. Last seen: ${seen}. Check the Actions page, then re-run only the failed jobs. ${RECOVERY}`);
    }
    log(`${what}: ${seen}. Asking again in 15 seconds.`);
    await sleep(RETRY_MS);
  }
}

// The commit a tag names. `refs/tags/` keeps a branch of the same name out. A
// tag that does not exist is final: waiting will not make a typo right.
async function commitOfTag(tag, repo, deadline, io) {
  const parts = tag.split("/");
  if (tag.includes("..") || parts.some((p) => p === "" || p === ".")) {
    throw new Refused(oneLine(`'${tag}' is not a tag name. Dispatch again with a release tag.`));
  }
  const path = `repos/${repo}/commits/refs/tags/${parts.map(encodeURIComponent).join("/")}`;
  return until(oneLine(`tag ${tag}`), async () => {
    let commit;
    try {
      commit = await io.api(path);
    } catch (e) {
      if (!/HTTP (404|422)\b/.test(e.message)) throw e;
      throw new Refused(oneLine(`there is no tag ${tag}: ${e.message}. Dispatch again with a release tag.`));
    }
    if (!SHA.test(commit?.sha)) throw new Error("the answer names no commit");
    return { done: commit.sha };
  }, deadline, io);
}

// Passes, or throws. `sha` is a full commit id.
async function judge(sha, repo, deadline, io) {
  const what = `commit ${sha}`;
  await until(what, async () => {
    const compare = await io.api(`repos/${repo}/compare/main...${sha}?per_page=1`);
    const status = compare?.status;
    if (status === "ahead" || status === "diverged") {
      throw new Refused(`${what} is not on main (compare says '${status}'). Only commits on main are published. Use a tag that is on main.`);
    }
    if (status !== "behind" && status !== "identical") throw new Error(`the compare answer has status '${status}'`);

    const list = await io.api(`repos/${repo}/actions/workflows/conformance.yml/runs?head_sha=${sha}&event=push&branch=main&per_page=100`);
    if (!Array.isArray(list?.workflow_runs)) throw new Error("the answer has no workflow_runs list");
    const mine = list.workflow_runs.filter((r) => r.head_sha === sha && r.event === "push" && r.head_branch === "main");
    if (!mine.every((r) => Number.isInteger(r.run_number))) throw new Error("a run has no run_number");
    const run = mine.sort((a, b) => b.run_number - a.run_number)[0];
    if (!run) return { waiting: "no push run of conformance.yml on main" };
    if (typeof run.status !== "string") throw new Error("the run has no status");
    if (run.status !== "completed") return { waiting: `run ${run.html_url} is ${run.status}` };
    if (run.conclusion !== "success") {
      throw new Refused(`${what}: conformance run ${run.html_url} ended '${run.conclusion}'. If it was flaky, re-run it and then re-run only the failed jobs of this release run. For a real failure, fix forward. ${RECOVERY}`);
    }
    io.log(`${what} is on main and its conformance run passed: ${run.html_url}`);
    return { done: true };
  }, deadline, io);
}

// Returns { npm_sha, go_sha }; an empty one means nothing to publish there.
// One commit that does not pass fails the whole gate.
export async function gate(env, io) {
  const repo = env.GITHUB_REPOSITORY;
  const deadline = io.now() + DEADLINE_MS;
  const out = { npm_sha: "", go_sha: "" };
  if (env.EVENT === "push") {
    // release-please's sha is the commit it tagged v<version>. The commit that
    // started this run can be a later one.
    if (!SHA.test(env.RELEASE_SHA)) {
      throw new Refused(`release-please reported a release but no commit sha ('${oneLine(env.RELEASE_SHA ?? "")}'). ${RECOVERY}`);
    }
    out.npm_sha = out.go_sha = env.RELEASE_SHA;
  } else if (env.EVENT === "workflow_dispatch") {
    if (!env.PUBLISH_REF && !env.GO_TAG) throw new Refused("set publish_ref and/or go_tag; there is nothing to judge");
    if (env.PUBLISH_REF) out.npm_sha = await commitOfTag(env.PUBLISH_REF, repo, deadline, io);
    if (env.GO_TAG) out.go_sha = await commitOfTag(env.GO_TAG, repo, deadline, io);
  } else {
    throw new Refused(`the gate does not know the event '${env.EVENT}'`);
  }
  for (const sha of new Set([out.npm_sha, out.go_sha].filter(Boolean))) await judge(sha, repo, deadline, io);
  return out;
}

// The jobs that were expected and did not end in success. NEEDS is the
// workflow's toJSON(needs).
export function unfinished(env) {
  const needs = JSON.parse(env.NEEDS);
  const expected = [];
  if (env.EVENT === "push") {
    if (!needs["release-please"]) throw new Error("NEEDS has no release-please job");
    if (needs["release-please"].outputs?.releases_created === "true") expected.push("publish-npm", "tag-go", "release-assets");
  } else if (env.EVENT === "workflow_dispatch") {
    if (env.PUBLISH_REF) expected.push("publish-npm");
    if (env.GO_TAG) expected.push("release-assets");
  } else {
    throw new Error(`unknown event '${env.EVENT}'`);
  }
  return expected.filter((job) => needs[job]?.result !== "success").map((job) => `${job} ended '${needs[job]?.result}'`);
}

const ghApi = (path) => new Promise((resolve, reject) => {
  execFile("gh", ["api", path], { timeout: 30_000, maxBuffer: 64 * 1024 * 1024 }, (error, stdout, stderr) => {
    if (error) return reject(new Error(stderr.trim() || error.message));
    try {
      resolve(JSON.parse(stdout));
    } catch {
      reject(new Error("the answer is not JSON"));
    }
  });
});

async function main(command) {
  if (command === "gate") {
    const out = await gate(process.env, {
      api: ghApi,
      now: () => performance.now(),
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
      log: console.log,
    });
    appendFileSync(process.env.GITHUB_OUTPUT, `npm_sha=${out.npm_sha}\ngo_sha=${out.go_sha}\n`);
  } else if (command === "complete") {
    const left = unfinished(process.env);
    if (left.length) throw new Error(`this run did not publish all it was asked to: ${left.join(", ")}. ${RECOVERY}`);
    console.log("everything this run was asked to publish is published");
  } else {
    throw new Error(`usage: release-gate.mjs gate|complete, got '${command ?? ""}'`);
  }
}

// realpath on both sides: a mismatch here would exit 0 having judged nothing.
if (realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  main(process.argv[2]).catch((e) => {
    console.log(`::error::${oneLine(e.message)}`);
    process.exitCode = 1;
  });
}
