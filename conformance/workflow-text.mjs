// Text helpers shared by the workflow tests. Not a test file.
import assert from "node:assert/strict";

const code = (text) => text.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");

// The text of one top-level job, from `  <name>:` to the next job or EOF.
// Comment lines are dropped so prose never trips a guard.
export function jobText(workflow, name) {
  const m = workflow.match(new RegExp(`^  ${name}:\\n([\\s\\S]*?)(?=^  [a-z][a-z0-9-]*:\\n|(?![\\s\\S]))`, "m"));
  assert.ok(m, `job "${name}" not found`);
  return code(m[1]);
}

// One entry per `- name:` / `- uses:` step of a job or workflow text.
export const stepsOf = (text) => text.split(/\n(?=      - )/).slice(1);

// The one step whose `name:` is exactly `name`.
export function stepNamed(text, name) {
  const found = stepsOf(text).filter((s) => s.split("\n")[0] === `      - name: ${name}`);
  assert.equal(found.length, 1, `expected exactly one step named "${name}", found ${found.length}`);
  return found[0];
}

// The `permissions:` block of a job text as an object, {} for `permissions: {}`.
export function permissionsOf(text) {
  if (/^    permissions: \{\}$/m.test(text)) return {};
  const m = text.match(/^    permissions:\n((?:      .*\n)+)/m);
  assert.ok(m, "the job states no permissions");
  return Object.fromEntries([...m[1].matchAll(/^      ([a-z-]+): ([a-z]+)/gm)].map((p) => [p[1], p[2]]));
}

// The shell script of a step written as `run: |`.
export function runScript(step) {
  const m = step.match(/^        run: \|\n((?:(?:          .*)?(?:\n|$))*)/m);
  assert.ok(m, "the step has no `run: |` block");
  return m[1].replace(/^          /gm, "");
}
