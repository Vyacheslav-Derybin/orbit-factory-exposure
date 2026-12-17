import { spawn } from "node:child_process";
import { readFileSync, mkdirSync, openSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const root = dirname(fileURLToPath(import.meta.url));
const env = { ...process.env };
for (const line of readFileSync(resolve(root, ".env"), "utf8").split(/\r?\n/)) {
  const m = line.match(/^([A-Z0-9_]+)=(.*)$/);
  if (m) env[m[1]] = m[2].trim();
}
const logDir = resolve(root, "logs");
mkdirSync(logDir, { recursive: true });
const tsxCli = resolve(root, "node_modules/tsx/dist/cli.mjs");
const roles = [
  ["planner", env.PLANNER_AGENT_ID, env.PLANNER_API_KEY],
  ["executor", env.EXECUTOR_AGENT_ID, env.EXECUTOR_API_KEY],
  ["reviewer", env.REVIEWER_AGENT_ID, env.REVIEWER_API_KEY],
];
for (const [role, id, key] of roles) {
  const out = openSync(resolve(logDir, `${role}-stdout.log`), "a");
  const child = spawn(process.execPath, [tsxCli, "seat.ts"], {
    cwd: root,
    env: { ...env, AGENT_ROLE: role, BAND_AGENT_ID: id, BAND_API_KEY: key },
    detached: true,
    stdio: ["ignore", out, out],
    windowsHide: true,
  });
  child.unref();
  console.log(`${role}: pid ${child.pid}`);
}
