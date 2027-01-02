// `scar lint` reads .scars/*.md and .scars/candidates/*.md at the repo root and
// nothing else. A scar anywhere else passes lint because nothing opens it, so
// no other file may be tracked under a .scars directory. This test checks the
// tracked tree (git ls-files).
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

// Shapes, not file names: a new scar needs no edit here. At the top level lint
// skips names starting with "_" and every spelling of readme.md and
// template.md; in candidates/ it reads every *.md. The suffix is case sensitive.
const READ = [
  /^\.scars\/(?!_)(?!(?:[Rr][Ee][Aa][Dd][Mm][Ee]|[Tt][Ee][Mm][Pp][Ll][Aa][Tt][Ee])\.md$)[^/]*\.md$/,
  /^\.scars\/candidates\/[^/]*\.md$/,
];
// Files the scar tool writes that hold no scar.
const SUPPORT = new Set([".scars/README.md", ".scars/template.md", ".scars/config.json", ".scars/candidates/.gitkeep"]);

// The paths that belong to a .scars directory, anywhere, and that lint never reads.
const unread = (paths) => paths.filter((p) => p.split("/").some((part) => part.toLowerCase() === ".scars")
  && !SUPPORT.has(p) && !READ.some((shape) => shape.test(p)));

test("the scar shapes lint reads and the support files are accepted", () => {
  assert.deepEqual(unread([
    ".scars/0003-a-new-scar.fence.md",
    ".scars/candidates/a-new-candidate.md",
    ".scars/candidates/_x.md",
    ".scars/README.md",
    ".scars/template.md",
    ".scars/config.json",
    ".scars/candidates/.gitkeep",
    "docs/scars.md",
    "conformance/scar-files.test.mjs",
  ]), []);
});

test("every path lint would never read is rejected", () => {
  const bad = [
    ".scars/candidates/sub/zz.md",
    ".scars/sub/zz.md",
    ".scars/archive/zz.md",
    ".scars/_zz.md",
    ".scars/readme.md",
    ".scars/Template.md",
    ".scars/zz.MD",
    ".scars/candidates/zz.MD",
    ".scars/candidates/zz.markdown",
    ".scars/candidates/zz",
    ".scars/candidates",
    ".scars",
    ".Scars/candidates/zz.md",
    "go/.scars/candidates/zz.md",
    "go/.scars/README.md",
  ];
  assert.deepEqual(unread(bad), bad);
});

test("no tracked file sits where scar lint never reads it", () => {
  const tracked = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, maxBuffer: 1 << 28 })
    .toString("utf8").split("\0").filter(Boolean);
  assert.ok(tracked.includes(".scars/template.md"), "the listing sees .scars");
  assert.deepEqual(unread(tracked), [],
    "scar lint never reads these files. Move a new scar to .scars/candidates/<slug>.md at the repo root " +
    "(a promoted one belongs in .scars/<id>-<slug>.<type>.md); keep anything else out of .scars/");
});
