#!/usr/bin/env node
// Static-export build (output: "export") used by build.sh to embed the UI into
// the single Go binary. It runs `NEXT_EXPORT=1 next build`.
//
// Next cannot statically export the dynamic /api/* route handlers (the Neon-auth
// proxy at /api/auth/[...path] and the /api/domains/** domain-ownership routes):
// they forward each request to a backend, so they are inherently dynamic, and
// `output: "export"` rejects them. In the embedded single-binary build the Go
// backend serves all of /api/* itself, so these Next routes are not needed in
// the export at all. We therefore move src/app/api aside for the duration of the
// export build and restore it afterward (always, even on failure/interrupt).
//
// This affects ONLY the static-export build. The standard `next build` (the
// Vercel path, `npm run build`) does not run this script and is unchanged.
import { spawnSync } from "node:child_process";
import { existsSync, renameSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const apiDir = join(webRoot, "src", "app", "api");
// Stash outside src/app so Next never scans it during the build.
const stashDir = join(webRoot, ".export-api-stash");

let stashed = false;

function restore() {
  // Put the api routes back exactly where they were.
  if (existsSync(stashDir) && !existsSync(apiDir)) {
    renameSync(stashDir, apiDir);
  }
  stashed = false;
}

// Recover from a previous interrupted run before starting.
if (existsSync(stashDir) && !existsSync(apiDir)) {
  renameSync(stashDir, apiDir);
}

process.on("exit", restore);
for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(sig, () => {
    restore();
    process.exit(1);
  });
}

try {
  if (existsSync(apiDir)) {
    renameSync(apiDir, stashDir);
    stashed = true;
  }
  const res = spawnSync("npx", ["--no-install", "next", "build"], {
    cwd: webRoot,
    stdio: "inherit",
    env: { ...process.env, NEXT_EXPORT: "1" },
  });
  restore();
  process.exit(res.status ?? 1);
} catch (err) {
  restore();
  console.error(err);
  process.exit(1);
} finally {
  if (stashed) restore();
}
