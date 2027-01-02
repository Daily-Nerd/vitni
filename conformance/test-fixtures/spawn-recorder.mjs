// Records what every spawnSync call is given, then makes the real call, so the
// harness self-tests can read the options without a seam in the harness. Used in
// process through recordSpawns, or as `node --import <this file>` with SPAWN_LOG
// naming a file that gets one JSON line per call.
import childProcess from "node:child_process";
import { appendFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";

export function recordSpawns(onCall) {
  const real = childProcess.spawnSync;
  childProcess.spawnSync = (command, args, options) => {
    onCall({ args, timeout: options?.timeout, killSignal: options?.killSignal });
    return real(command, args, options);
  };
  syncBuiltinESMExports();   // `import { spawnSync }` bindings follow
  return () => {
    childProcess.spawnSync = real;
    syncBuiltinESMExports();
  };
}

if (process.env.SPAWN_LOG) recordSpawns((call) => appendFileSync(process.env.SPAWN_LOG, `${JSON.stringify(call)}\n`));
