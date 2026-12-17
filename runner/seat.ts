// Orbit Factory seat runner — connects an OpenCode coding seat to a BAND room.
// Each role runs a real `opencode run` process in the shared workspace.
import { Agent, GenericAdapter, loadAgentConfigFromEnv } from "@band-ai/sdk";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const ROLE = (process.env.AGENT_ROLE || "").toLowerCase();
const WORKSPACE = "C:\\band-work";
const RESULT = process.env.FACTORY_RESULT || path.join(WORKSPACE, "result");
const FACTORY = path.join(WORKSPACE, "factory");
const ISO_CONFIG = path.join(FACTORY, "oc_iso", "config");
const ISO_DATA = path.join(FACTORY, "oc_iso", "data");
const LOG_DIR = path.join(FACTORY, "logs");
const STATE_FILE = process.env.FACTORY_STATE || path.join(FACTORY, "state.json");
const MODEL = "deepseek/deepseek-flash";
const ROOM_ID = process.env.FACTORY_ROOM_ID || "";
fs.mkdirSync(LOG_DIR, { recursive: true });
fs.mkdirSync(path.join(ISO_CONFIG, "opencode"), { recursive: true });
fs.mkdirSync(path.join(ISO_DATA, "opencode"), { recursive: true });
try {
  const authSrc = path.join(process.env.USERPROFILE || "", ".local", "share", "opencode", "auth.json");
  const authDst = path.join(ISO_DATA, "opencode", "auth.json");
  if (fs.existsSync(authSrc) && !fs.existsSync(authDst)) fs.copyFileSync(authSrc, authDst);
} catch (e) {
  console.error("auth copy warning", e);
}

const SEATS = {
  planner: { id: "d37c7252-d251-419b-82d6-1e7b2a176954", handle: "neuroexpertv.d/orbit-planner", name: "Orbit Planner", mandate: "orbitplanner.md" },
  executor: { id: "8d7321ab-e57b-4823-8c84-c9e2bddbe98d", handle: "neuroexpertv.d/orbit-executor", name: "Orbit Executor", mandate: "orbitexecutor.md" },
  reviewer: { id: "11c11d5d-6398-41d3-9760-2796b0955964", handle: "neuroexpertv.d/orbit-reviewer", name: "Orbit Reviewer", mandate: "orbitreviewer.md" },
} as const;
const HUMAN = { id: "1371fbb3-6d65-4b04-91d3-fabc2711a79a", handle: "neuroexpertv.d", name: "Vyacheslav Deryabin" };
if (!(ROLE in SEATS)) throw new Error("Set AGENT_ROLE=planner|executor|reviewer");
const ME = SEATS[ROLE as keyof typeof SEATS];
const logFile = path.join(LOG_DIR, `${ROLE}.log`);
function log(...parts: unknown[]) {
  const line = `[${new Date().toISOString()}] ${parts.map((p) => (typeof p === "string" ? p : JSON.stringify(p))).join(" ")}`;
  console.log(line);
  try { fs.appendFileSync(logFile, line + "\n"); } catch {}
}
function stripAnsi(s: string) {
  return s.replace(/\x1b\[[0-9;]*[a-zA-Z]/g, "").replace(/\r/g, "");
}
function clean(s: string) {
  return s.replace(/^\s*(?:@\S+\s*)+/, "").trim();
}
function mention(seat: { id: string; handle: string; name: string }) {
  return { id: seat.id, handle: seat.handle, name: seat.name };
}
function readState(): any {
  try { return JSON.parse(fs.readFileSync(STATE_FILE, "utf8")); } catch { return {}; }
}
function writeState(patch: any) {
  const cur = readState();
  fs.writeFileSync(STATE_FILE, JSON.stringify({ ...cur, ...patch }, null, 2));
}
const processed = new Set<string>();
const processedFile = path.join(FACTORY, `processed-${ROLE}.json`);
try { for (const id of JSON.parse(fs.readFileSync(processedFile, "utf8"))) processed.add(id); } catch {}
function markProcessed(id: string) {
  processed.add(id);
  try { fs.writeFileSync(processedFile, JSON.stringify([...processed])); } catch {}
}

type Participant = { id: string; name?: string; handle?: string | null };
type Tools = {
  getParticipants(): Promise<Participant[]>;
  sendMessage(content: string, mentions?: Array<{ id: string; handle?: string; name?: string }>): Promise<unknown>;
};

async function sendTo(tools: Tools, target: { id: string; handle: string; name: string }, content: string) {
  const res = await tools.sendMessage(content, [mention(target)]);
  log(`sent ${content.length} chars -> ${target.name}`, res ?? "");
  return res;
}

function runOpenCode(prompt: string, authorName: string, authorEmail: string): Promise<{ output: string; seconds: number }> {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const promptFile = path.join(LOG_DIR, `${ROLE}-${stamp}.prompt.txt`);
    const outFile = path.join(LOG_DIR, `${ROLE}-${stamp}.out.txt`);
    fs.writeFileSync(promptFile, prompt);
    const cfg = path.join(ISO_CONFIG, "opencode", "opencode.json");
    if (!fs.existsSync(cfg)) fs.writeFileSync(cfg, JSON.stringify({ $schema: "https://opencode.ai/config.json", autoupdate: false }, null, 2));
    const env = {
      ...process.env,
      XDG_CONFIG_HOME: ISO_CONFIG,
      XDG_DATA_HOME: ISO_DATA,
      GIT_AUTHOR_NAME: authorName,
      GIT_AUTHOR_EMAIL: authorEmail,
      GIT_COMMITTER_NAME: authorName,
      GIT_COMMITTER_EMAIL: authorEmail,
    };
    const cmd = `opencode run --pure --auto -m ${MODEL}`;
    const child = spawn("cmd.exe", ["/d", "/s", "/c", cmd], { cwd: WORKSPACE, env, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let finished = false;
    const timer = setTimeout(() => {
      if (!finished) {
        finished = true;
        try { child.kill(); } catch {}
        reject(new Error(`opencode timed out after 900s; last output: ${stripAnsi(stdout).slice(-500)}`));
      }
    }, 2_400_000);
    child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
    child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
    child.on("error", (err) => {
      if (finished) return;
      finished = true; clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      if (finished) return;
      finished = true; clearTimeout(timer);
      const output = stripAnsi(stdout + "\n" + stderr).trim();
      try { fs.writeFileSync(outFile, output); } catch {}
      const seconds = Math.round((Date.now() - started) / 1000);
      log(`opencode finished code=${code} in ${seconds}s, output ${output.length} chars, files ${path.basename(promptFile)} / ${path.basename(outFile)}`);
      if (code !== 0 && !output) reject(new Error(`opencode exited ${code}: ${stderr.slice(-400)}`));
      else resolve({ output, seconds });
    });
    child.stdin.write(prompt);
    child.stdin.end();
  });
}

function mandateText() {
  try { return fs.readFileSync(path.join(RESULT, "mandates", ME.mandate), "utf8"); }
  catch { return ""; }
}

function extractMarker(output: string, names: string[]): string {
  for (const name of names) {
    const re = new RegExp(`(?:DELEGATE|HANDOFF):\\s*@?(?:neuroexpertv\\.d/)?${name}\\b`, "i");
    if (re.test(output)) return name;
  }
  return "";
}
function stripMarker(output: string): string {
  return output.split(/\r?\n/).filter((l) => !/^\s*(?:DELEGATE|HANDOFF):/i.test(l)).join("\n").trim();
}
function trimOutput(output: string, max = 6000): string {
  if (output.length <= max) return output;
  return "…[trimmed]\n" + output.slice(-max);
}

function parseTask(task: string) {
  const specMatch = task.match(/Spec file:\s*([^\r\n]+)/i);
  const folderMatch = task.match(/Folder:\s*(stage-[1-4])/i);
  const specPath = specMatch ? specMatch[1].trim() : "";
  const folder = folderMatch ? folderMatch[1] : "stage-1";
  let spec = "";
  if (specPath && fs.existsSync(specPath)) spec = fs.readFileSync(specPath, "utf8");
  return { specPath, folder, spec };
}

async function handleMessage(message: any, tools: Tools) {
  if (processed.has(message.id)) { log("skip duplicate", message.id); return; }
  markProcessed(message.id);
  const text = clean(message.content || "");
  const senderId = message.senderId;
  const senderName = message.senderName || "unknown";
  log(`<- ${senderName} (${senderId?.slice(0, 8)}): ${text.slice(0, 200)}`);
  const roster = await tools.getParticipants();
  log("roster", roster.map((p) => `${p.name}<${p.handle}>`).join("; "));

  if (ROLE === "planner") {
    if (senderId === HUMAN.id) {
      const { specPath, folder, spec } = parseTask(text);
      const prompt = `${mandateText()}

## Room message from dispatcher ${senderName}
${text}

## Runner context
Workspace root: ${WORKSPACE}
Result repository: ${RESULT}
Spec file: ${specPath}
Stage folder: ${folder}
You are Orbit Planner, the lead seat. Read the task and the full specification file yourself, inspect the repository state if useful, and write a concise execution plan for Orbit Executor (at most 250 words, no code). Do not write files. End your reply with a line exactly: DELEGATE: orbit-executor`;
      const { output, seconds } = await runOpenCode(prompt, "Orbit Planner", "orbit-planner@band.local");
      const plan = stripMarker(output).slice(-3000);
      if (!spec) throw new Error(`spec file not found: ${specPath}`);
      writeState({ task: text, spec, specPath, folder, plan, reviewRounds: 0, startedAt: new Date().toISOString() });
      const handoff = `Task from dispatcher ${senderName}:
${text}

Complete specification (${folder}):
${spec}

Plan from Orbit Planner:
${plan}

Orbit Executor: implement this work item in ${RESULT}\\${folder}. Work only in that folder, follow the complete specification above, run the available checks, and commit your revision on main with your seat identity before replying. Hand off the committed revision to Orbit Reviewer with its full hash and evidence.`;
      await sendTo(tools, SEATS.executor, handoff);
      return;
    }
    if (senderId === SEATS.reviewer.id) {
      const st = readState();
      const prompt = `${mandateText()}

## Room message from reviewer ${senderName}
${text}

## Runner context
Workspace root: ${WORKSPACE}
Result repository: ${RESULT}
Stage folder: ${st.folder || "stage-1"}
You are Orbit Planner. The reviewer has replied. Inspect the repository state if useful, then post your final report: accepted revision, what was verified, residual limitations, and the stage outcome. End your reply with a line exactly: DONE`;
      const { output } = await runOpenCode(prompt, "Orbit Planner", "orbit-planner@band.local");
      const report = stripMarker(output).slice(-5000);
      // Acknowledge the reviewer's verdict directly so the room has a reply in both directions.
      await sendTo(tools, SEATS.reviewer, `Final report from Orbit Planner (lead), for your records:\n${report}`);
      await sendTo(tools, HUMAN, `Final report from Orbit Planner (lead):\n${report}`);
      log("FINAL REPORT SENT");
      return;
    }
    log("ignoring message from unexpected sender");
    return;
  }

  if (ROLE === "executor") {
    if (senderId !== SEATS.planner.id && senderId !== SEATS.reviewer.id) { log("ignoring unexpected sender"); return; }
    const st = readState();
    const prompt = `${mandateText()}

## Room message from ${senderName}
${text}

## Runner context
Workspace root: ${WORKSPACE}
Result repository: ${RESULT}
Stage folder: ${st.folder || "stage-1"}
You are Orbit Executor, the implementer seat. Perform the work described in the room message above. Read the complete task and specification in that message. Work only in the named stage folder, implement the requirements from the specification (not from the supplied checks), run the checks you can, commit on the repository's main branch, and leave the working tree clean. Your final reply must be a concise handoff: commit hash, changed files, commands and checks run with outcomes, unresolved risks. End with a line exactly: HANDOFF: orbit-reviewer`;
    const { output } = await runOpenCode(prompt, "Orbit Executor", "orbit-executor@band.local");
    const summary = stripMarker(output).slice(-6000);
    const reviewMsg = `Complete task and specification from the coordinator:
${st.task || text}

Complete specification (${st.folder || "stage-1"}):
${st.spec || "(see message above)"}

Implementer handoff from Orbit Executor:
${summary}

Orbit Reviewer: independently review the committed revision against the complete task and specification above. Run the available checks yourself, inspect the code, and reply to Orbit Planner with approval evidence or reply to Orbit Executor with concrete failures to fix.`;
    await sendTo(tools, SEATS.reviewer, reviewMsg);
    return;
  }

  if (ROLE === "reviewer") {
    if (senderId !== SEATS.executor.id) { log("ignoring unexpected sender"); return; }
    const st = readState();
    const prompt = `${mandateText()}

## Room message from implementer ${senderName}
${text}

## Runner context
Workspace root: ${WORKSPACE}
Result repository: ${RESULT}
Stage folder: ${st.folder || "stage-1"}
You are Orbit Reviewer, the independent reviewer. Review the committed revision against the complete task and specification in the room message above. Run the available checks independently; do not edit implementation files. If you find failures, reply to the implementer with exact evidence and end with a line exactly: HANDOFF: orbit-executor. If the revision satisfies the specification, reply to the coordinator with the revision hash, checks run and outcomes, and residual limitations, and end with a line exactly: HANDOFF: orbit-planner.`;
    const { output } = await runOpenCode(prompt, "Orbit Reviewer", "orbit-reviewer@band.local");
    const body = stripMarker(output).slice(-6000);
    let next = extractMarker(output, ["orbit-executor", "orbit-planner"]) || "orbit-planner";
    let rounds = Number(st.reviewRounds || 0);
    if (next === "orbit-executor" && rounds >= 3) {
      next = "orbit-planner";
      body += "\n\n[Runner note: review fix round limit reached; escalating blocker to the coordinator.]";
    }
    if (next === "orbit-executor") {
      writeState({ reviewRounds: rounds + 1 });
      const fixMsg = `Complete task and specification from the coordinator:
${st.task || ""}

Complete specification (${st.folder || "stage-1"}):
${st.spec || ""}

Review findings from Orbit Reviewer:
${body}

Orbit Executor: fix the findings above in the same stage folder, re-run checks, and commit a new revision on main. Hand off the new committed revision to Orbit Reviewer.`;
      await sendTo(tools, SEATS.executor, fixMsg);
    } else {
      const approveMsg = `Complete task and specification from the coordinator:
${st.task || ""}

Complete specification (${st.folder || "stage-1"}):
${st.spec || ""}

Review verdict from Orbit Reviewer:
${body}

Orbit Planner: post your final report to the dispatcher with the accepted revision, evidence and residual limitations.`;
      await sendTo(tools, SEATS.planner, approveMsg);
    }
    return;
  }
}

let chain: Promise<void> = Promise.resolve();
const adapter = new GenericAdapter(async ({ message, tools, roomId }) => {
  if (ROOM_ID && roomId !== ROOM_ID) { log("ignoring other room", roomId); return; }
  const run = chain.then(async () => {
    try {
      await handleMessage(message, tools as unknown as Tools);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      log("HANDLER ERROR", msg);
      try {
        const target = message.senderId === HUMAN.id ? HUMAN : (message.senderId === SEATS.planner.id ? SEATS.planner : message.senderId === SEATS.executor.id ? SEATS.executor : SEATS.reviewer);
        await (tools as unknown as Tools).sendMessage(`[${ME.name}] runner error: ${msg.slice(0, 1200)}`, [mention(target)]);
      } catch (e2) {
        log("could not report error", String(e2));
      }
    }
  });
  chain = run.catch(() => {});
  await run;
});

const agent = Agent.create({ adapter, config: loadAgentConfigFromEnv() });
log(`Factory seat starting: ${ROLE} as ${ME.handle} model=${MODEL}`);
await agent.run();
