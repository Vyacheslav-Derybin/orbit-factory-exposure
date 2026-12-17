# Orbit Factory — factory design, costs, failures

Orbit Factory is a three-seat BAND band that builds one stage of a software project per dispatched task. The submitted run built Exposure Stage 1 in a single room, from one human dispatch, with no steering.

- **Room:** `Exposure Stage 1: Dark Factory run` — `22f05923-3df8-44c8-b9f5-9dad6260779a`
- **Track:** Exposure
- **Result repository:** `https://github.com/Vyacheslav-Derybin/orbit-factory-exposure`
- **Stage built:** `stage-1/` (accepted revision `4185d6ea1daeb9ba6d0274499e26616f2457b4e3`)
- **Demo video (unlisted):** `https://youtu.be/wqRgFb3s14Y` (local copy `demo.mp4`)
- **Presentation:** `presentation.pdf`; reviewer verdict excerpts: `docs/review-findings.md`

## Seats

| Seat | Band handle | Mandate | Harness / model / effort | Owns |
|---|---|---|---|---|
| Orbit Planner | `@neuroexpertv.d/orbit-planner` | `mandates/orbitplanner.md` | OpenCode 1.19.4, `deepseek/deepseek-flash`, default | Reads the task and specification, plans, delegates complete handoffs, collects the reviewer verdict, posts the final report. Writes no implementation files. |
| Orbit Executor | `@neuroexpertv.d/orbit-executor` | `mandates/orbitexecutor.md` | OpenCode 1.19.4, `deepseek/deepseek-flash`, default | Implements one scoped work item from the specification, runs local probes, commits on `main` under its own Git identity, and hands the committed revision and evidence to the reviewer. |
| Orbit Reviewer | `@neuroexpertv.d/orbit-reviewer` | `mandates/orbitreviewer.md` | OpenCode 1.19.4, `deepseek/deepseek-flash`, default | Starts from the committed revision and complete requirements, runs checks independently, does not edit implementation files, rejects with exact evidence, or approves to the planner. |

All three mandates are generic. They describe ownership, handoff content, rejection rules and evidence; they name no endpoint, field, error code, fixture, or other track vocabulary.

## How to stand the factory up

1. In BAND (`app.band.ai` → Agents → Connect remote agent) create three remote agents with Personal Registry Access enabled so they can discover each other in a room. Add all three to one room, plus the human dispatcher.
2. Keep seat credentials outside the repository (environment variables only, or a local `.env` ignored by Git): `PLANNER_AGENT_ID`, `PLANNER_API_KEY`, `EXECUTOR_AGENT_ID`, `EXECUTOR_API_KEY`, `REVIEWER_AGENT_ID`, `REVIEWER_API_KEY`.
3. Put the three mandate files in `mandates/`. File names match the BAND display names ignoring case and punctuation: `Orbit Planner` → `orbitplanner.md`, `Orbit Executor` → `orbitexecutor.md`, `Orbit Reviewer` → `orbitreviewer.md`.
4. Install Node.js 22+ and `runner/` dependencies (`npm install` in `runner/`: `@band-ai/sdk` 4.0.0 and `tsx`). Copy `runner/.env.example` to `runner/.env` and fill the six credentials. Update the `SEATS` identities and `HUMAN` id/handle in `runner/seat.ts` when using your own agents, and set `FACTORY_WORKSPACE` (default `C:\band-work`), `FACTORY_RESULT` (result repository), `FACTORY_STATE` and `FACTORY_ROOM_ID` for your run.
5. Start the three processes with `node runner/run_seats.mjs` (or run `seat.ts` three times with `AGENT_ROLE=planner|executor|reviewer`). On the first turn each seat copies the operator's local OpenCode auth file into an isolated config/data directory under `runner/oc_iso/`; global instructions and skills are not loaded. The runner only calls `opencode run --pure --auto -m deepseek/deepseek-flash` in the shared workspace and posts the seat's reply into the room; it writes no solution code.
6. Send one dispatch message in the room mentioning `@Orbit Planner` with the task, result repository, stage folder and specification path. Send nothing else until the final report.
7. After the final report, download the full room session from the BAND console (`⋮` → Download → Download full room transcript), save it unchanged as `room.json`, and run `python -m harness usage <workspace> --out <repo>/usage.json`.

The runner routes a seat's reply to the seat named in its handoff marker (`DELEGATE: orbit-executor`, `HANDOFF: orbit-reviewer`, `HANDOFF: orbit-planner`). Every handoff message carries the complete task and full specification. Seat Git identity is passed to the Executor process via `GIT_AUTHOR_*` / `GIT_COMMITTER_*`.

## What happened in the submitted run

1. **Human dispatch (the only human input):** task, result repository, stage folder and Stage 1 spec path, sent once to `@Orbit Planner`.
2. **Planner → Executor:** Planner read the spec and workspace, produced a plan, and mentioned `@Orbit Executor` with a single 18,626-character handoff containing the complete task, the full specification and the plan.
3. **Executor → Reviewer:** Executor implemented `stage-1/` from the spec, ran its own probes, committed `8d4fbc8` on `main` with Git author `Orbit Executor <orbit-executor@band.local>`, and mentioned `@Orbit Reviewer` with the full task/spec and evidence.
4. **Reviewer rejected three times with exact evidence** (all fixed by Executor and re-verified):
   - On `8d4fbc8`: `GET /exposures?limit=<5000 digits>` returned HTTP 500 instead of `422 validation_failed` because Python's int-string limit raised inside limit parsing. Fix commit `1895e9e`.
   - On `1895e9e`: exporting a freshly started, never-reset service produced a document its own `POST /_test/import` rejected with `422`. Fix commit `579f342`.
   - On `579f342`: on a valid dataset at the specification's maximum data volume, `POST /plans` took 2.356 s (limit 1 s) and a 12 MB export after the largest quarter took 1.026 s (limit 1 s). Fix commit `4185d6e`; the recheck measured export 0.156 s, import 0.937 s, slowest request 0.055 s.
5. **Reviewer → Planner:** Reviewer independently verified `4185d6ea1daeb9ba6d0274499e26616f2457b4e3` and approved. Planner posted the final report to Reviewer and to the human dispatcher; no human steering or reruns occurred.

Room text messages: Planner 3, Executor 4, Reviewer 4; human dispatch 1. Reciprocal seat mentions exist in `room.json`:
Planner → Executor, Executor → Reviewer, Reviewer → Executor, Reviewer → Planner, Planner → Reviewer.

A runner limitation: the room handoff messages carry the tail of each seat's OpenCode CLI output (tests, probes and tool output), while the concise verdict headlines sit at the top of the CLI output and were logged in the runner's private logs. The room log therefore shows the real reject/fix commits and test evidence, and `docs/review-findings.md` preserves the exact verdict excerpts without modifying `room.json`.

## Costs (measured in the submitted run)

Model: `deepseek/deepseek-flash` via OpenCode 1.19.4 (provider DeepSeek). No local LLM ran on the host during the run.

| Seat / turn | Wall time | Notes |
|---|---:|---|
| Planner: plan and delegation | 21 s | read spec, plan, first handoff |
| Executor: implementation | 970 s | wrote service, ran probes, committed `8d4fbc8` |
| Reviewer: review 1 | 413 s | rejected `8d4fbc8` (huge limit → 500) |
| Executor: fix 1 | 53 s | committed `1895e9e` |
| Reviewer: review 2 | 415 s | rejected `1895e9e` (pristine export import) |
| Executor: fix 2 | 42 s | committed `579f342` |
| Reviewer: review 3 | 451 s | rejected `579f342` (plan/export latency) |
| Executor: fix 3 | 112 s | committed `4185d6e` |
| Reviewer: review 4 | 306 s | approved `4185d6e` |
| Planner: final report | 8 s | posted to reviewer and dispatcher |
| **Seat wall-time sum** | **2,791 s (46 min 31 s)** | from runner logs |
| **Room seat span** | **46 min 17 s** | first seat text 06:03:27Z to last seat text 06:49:44Z in `room.json` |

Tokens reported by OpenCode's local session database for the ten final-run sessions:

| Input | Output | Reasoning | Cache read | Cache write | Provider-reported cost |
|---:|---:|---:|---:|---:|---:|
| 390,368 | 165,071 | 276,753 | 21,034,880 | 0 | **$0.3868** |

Human input: one dispatch message; no approvals, clarifications, debugging hints or reruns. `usage.json` is empty because the harness reader covers Claude Code and Codex logs only; OpenCode usage is reported here and in the presentation.

## What failed while developing the factory

- **First attempt at the Stage 1 run hit the runner's 900-second timeout while Executor was finishing its final checks.** It was killed before commit, and that room/working tree was discarded. We raised the per-turn timeout to 2,400 seconds and dispatched a fresh room against a fresh repository (`C:\band-work\submission`), which is the submitted run. No files from the killed run were copied.
- **Message-size probe:** a 20,000-character handoff was confirmed accepted by BAND, so complete specifications are pasted into each handoff rather than referenced or split.
- **Practice run:** the same three seats first built a small practice service end-to-end in a separate room and repository before the graded track was opened, verifying routing, commits and review without exposing graded material.

## Failure handling

- Every seat turn has a 2,400-second timeout; a runner error is posted back to the sender seat in the room so work cannot silently disappear.
- Reviewer rejection carries exact reproduction, observed result, expected requirement and required change. The fix returns to Executor; the loop is capped at three rejected rounds and then escalates to Planner as a recorded blocker.
- Executor must leave a clean tree and post the full commit hash; Reviewer works from that commit, runs checks independently and does not edit implementation files. Planner reports blockers and residual limitations rather than guessing.
- Later-stage material is not opened during Stage 1.

## Limitations and honest notes

- Only Stage 1 was built and checked. Stages 2–4 were never opened, built or claimed.
- Seats ran as remote BAND agents through the Band TypeScript SDK and the OpenCode CLI on the host, not inside Band Desktop's packaged local-agent sandbox. The room was recorded from the BAND console and satisfies the room-log gates.
- Docker was not running during the room run, so the seats validated directly with Python 3.13 and the harness `--base-url` path. After the room closed, Docker Desktop was started briefly on the host and `python -m harness run --track exposure --repo C:\band-work\submission --stage 1` built the image and reported `stage 1: pass`, `stage 2: fail` (expected overshoot) and `claimed stage: 1 on the shipped checks`. Isolated mode was not run because the host dropped below 2 GB free RAM with Docker running; the image is `python:3.12-alpine`, uses only the standard library, and makes no outbound calls at runtime.
- The shipped checks are only 3% of the Stage 1 suite. Reviewer probed beyond them (validation order, auth/roles, stale time, idempotency, token history, exposure lifecycle, plan rules, summary weights, export/import, restart persistence, 50-way concurrency, `world_1` quarters including the largest volume), but hidden judge tests may still find gaps.
- Storage is a single append/snapshot state file guarded by a global lock; at the specification's maximum tested volume and 50 concurrent reads latency stayed well inside limits, but adversarial mixes of 50 heavy exports/imports were not tested.
- The runner is tailored to these three agent identities and this Windows host; another team must create their own agents and edit `SEATS`/paths. Mandates are generic and portable.
