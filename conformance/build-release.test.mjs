// Behaviour of go/build-release.sh, the one recipe for the released binaries,
// and of the pin file it reads. A fake `go` records what the script runs.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = join(ROOT, "go", "build-release.sh");
const PIN_FILE = join(ROOT, "go", "release-toolchain");
const pin = () => readFileSync(PIN_FILE, "utf8").trim();

test("the pin file is one exact X.Y.Z version and a newline", () => {
  assert.match(readFileSync(PIN_FILE, "utf8"), /^\d+\.\d+\.\d+\n$/);
});

test("the recipe script is executable", () => {
  assert.ok(statSync(SCRIPT).mode & 0o111);
});

// Run `body` with a temp dir holding a fake go that reports `version` and logs
// each call. The log path is written into the fake: its environment is closed.
function withFakeGo(version, body, buildStatus = 0) {
  const dir = mkdtempSync(join(tmpdir(), "vitni-recipe-"));
  const log = join(dir, "calls.jsonl");
  try {
    writeFileSync(join(dir, "go"), `#!${process.execPath}
const fs = require("node:fs");
const argv = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ argv, env: process.env, cwd: process.cwd() }) + "\\n");
if (argv[0] === "env") console.log(${JSON.stringify(version)});
if (argv[0] === "build") process.exitCode = ${buildStatus};
`);
    chmodSync(join(dir, "go"), 0o755);
    const calls = () => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").map(JSON.parse) : []);
    body({ dir, calls });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const HOSTILE = {
  GOEXPERIMENT: "nojsonv2", GOAMD64: "v3", GOFLAGS: "-tags=foo", GOFIPS140: "v1.0.0",
  GOTOOLCHAIN: "local", GOENV: "/nonexistent", GOWORK: "/nonexistent", CGO_ENABLED: "1",
};
const run = (dir, args, env, script = SCRIPT) => spawnSync(script, args, {
  cwd: dir, encoding: "utf8", timeout: 30_000,
  env: { PATH: `${dir}:${process.env.PATH}`, HOME: dir, GOOS: "linux", GOARCH: "amd64", ...env },
});
// macOS adds this to a process by itself; the script did not pass it.
const passed = ({ __CF_USER_TEXT_ENCODING, ...env }) => env;

test("go sees only the allow-list, whatever the caller exports", () => {
  withFakeGo(`go${pin()}`, ({ dir, calls }) => {
    const out = join(dir, "out", "bin");
    const env = { ...HOSTILE, GOCACHE: join(dir, "a cache"), UNRELATED: "1" };
    const res = run(dir, [out], env);
    assert.equal(res.status, 0, res.stderr);
    const want = {
      PATH: `${dir}:${process.env.PATH}`, HOME: dir, GOCACHE: join(dir, "a cache"), GOOS: "linux", GOARCH: "amd64",
      GOTOOLCHAIN: `go${pin()}`, GOENV: "off", GOWORK: "off", CGO_ENABLED: "0",
    };
    const got = calls();
    assert.deepEqual(got.map((c) => c.argv), [
      ["env", "GOVERSION"],
      ["build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", out, "./cmd/vitni-verify"],
    ]);
    for (const c of got) {
      assert.deepEqual(passed(c.env), want);
      assert.match(c.cwd, /\/go$/, "go runs in the module directory");
    }
  });
});

test("GOCACHE is passed only when the caller has one", () => {
  withFakeGo(`go${pin()}`, ({ dir, calls }) => {
    assert.equal(run(dir, [join(dir, "bin")], {}).status, 0);
    for (const c of calls()) assert.ok(!("GOCACHE" in c.env));
  });
});

test("a Go other than the pinned one builds nothing", () => {
  withFakeGo("go0.0.0", ({ dir, calls }) => {
    const res = run(dir, [join(dir, "bin")], {});
    assert.notEqual(res.status, 0);
    assert.ok(res.stderr.includes(`go0.0.0, pinned go${pin()}`), res.stderr);
    assert.deepEqual(calls().map((c) => c.argv[0]), ["env"]);
  });
});

test("a relative output path, a missing argument or a missing target never reaches go", () => {
  withFakeGo(`go${pin()}`, ({ dir, calls }) => {
    const out = join(dir, "bin");
    for (const [args, env, message] of [
      [["bin/x"], {}, /absolute/],
      [[], {}, /usage/],
      [[out, "extra"], {}, /usage/],
      [[out], { GOOS: "" }, /GOOS/],
      [[out], { GOARCH: "" }, /GOARCH/],
    ]) {
      const res = run(dir, args, env);
      assert.notEqual(res.status, 0, JSON.stringify([args, env]));
      assert.match(res.stderr, message);
    }
    assert.deepEqual(calls(), []);
  });
});

test("a pin file that is not X.Y.Z builds nothing", () => {
  withFakeGo("go1", ({ dir, calls }) => {
    mkdirSync(join(dir, "go-copy"));
    const script = join(dir, "go-copy", "build-release.sh");
    copyFileSync(SCRIPT, script);
    chmodSync(script, 0o755);
    for (const bad of ["1\n", "1.2.3\n4.5.6\n", "go1.2.3\n", ""]) {
      writeFileSync(join(dir, "go-copy", "release-toolchain"), bad);
      const res = run(dir, [join(dir, "bin")], {}, script);
      assert.notEqual(res.status, 0, JSON.stringify(bad));
      assert.match(res.stderr, /release-toolchain/);
    }
    assert.deepEqual(calls(), []);
  });
});

test("a failed go build fails the script", () => {
  withFakeGo(`go${pin()}`, ({ dir, calls }) => {
    assert.equal(run(dir, [join(dir, "bin")], {}).status, 3);
    assert.equal(calls().at(-1).argv[0], "build");
  }, 3);
});

test("an output path that is a directory is refused before go runs", () => {
  withFakeGo(`go${pin()}`, ({ dir, calls }) => {
    const res = run(dir, [dir], {});
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /is a directory/);
    assert.deepEqual(calls(), []);
  });
});

test("an unset HOME is reported before go runs", () => {
  withFakeGo(`go${pin()}`, ({ dir, calls }) => {
    const res = run(dir, [join(dir, "bin")], { HOME: undefined });
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /set HOME/);
    assert.deepEqual(calls(), []);
  });
});

test("an output path ending in a slash is refused before go runs", () => {
  withFakeGo(`go${pin()}`, ({ dir, calls }) => {
    for (const out of [`${join(dir, "new")}/`, `${dir}/`]) {
      const res = run(dir, [out], {});
      assert.notEqual(res.status, 0, out);
      assert.match(res.stderr, /(ends in a slash|is a directory)/, out);
    }
    assert.deepEqual(calls(), []);
    assert.ok(!existsSync(join(dir, "new")));
  });
});
