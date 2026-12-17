# Orbit Factory — Exposure Stage 1

Team: **Vyacheslav Deryabin** (solo)  
Track: **Exposure**  
Event: **Starfield Labs × BAND — Dark Factory Hackathon**, December 2026  
Result repository: `https://github.com/Vyacheslav-Derybin/orbit-factory-exposure`

This repository is the submission for a three-seat BAND software factory that built **Exposure Stage 1** from one human dispatch. The factory, its room log, and the service it produced are all here.

## What is in this repository

| Path | What it is |
|---|---|
| `README.md` | This file: team, track, layout, how to run the stage and where the evidence is. |
| `FACTORY.md` | Factory design, seats and mandates, setup, measured costs, bad results caught, failure handling, limitations. |
| `mandates/` | One generic mandate per BAND seat: `orbitplanner.md`, `orbitexecutor.md`, `orbitreviewer.md`. Each starts with the seat's actual harness and model. |
| `room.json` | Unchanged full-session download from the BAND console for the submitted run (`Exposure Stage 1: Dark Factory run`). |
| `usage.json` | Output of `python -m harness usage C:\band-work --out usage.json`; the seats ran OpenCode, so the Claude/Codex token reader counted 0 sessions. Token and cost measurements from OpenCode's local session DB are reported in `FACTORY.md`. |
| `stage-1/` | The complete Stage 1 Exposure service: `app.py` (Python 3 stdlib), `Dockerfile`, `RUN.md`. No later stage was built or opened. |
| `runner/` | The factory runner used to connect the three BAND seats to real OpenCode processes. No credentials are stored here (`runner/.env.example` only). |
| `presentation.pdf` | The presentation uploaded to the event hub. |
| `demo.mp4` | Local copy of the demo video uploaded to YouTube (unlisted): https://youtu.be/wqRgFb3s14Y |
| `docs/review-findings.md` | Excerpts of Orbit Reviewer's three rejection verdicts and final approval from the runner's private logs. |

## Stage reached

**Stage 1: complete and accepted by the factory's independent reviewer.**

- Accepted revision: `4185d6ea1daeb9ba6d0274499e26616f2457b4e3` (`stage-1/`: `app.py`, `Dockerfile`, `RUN.md`), working tree clean.
- Shipped check run after the room closed (Docker build + host mode):

```text
python -m harness run --track exposure --repo C:\band-work\submission --stage 1
  stage 1: pass
  stage 2: fail
highest contiguous stage: 1
claimed stage: 1 on the shipped checks
```

The stage-2 failure is the expected overshoot probe (a Stage 1 folder must not pass the Stage 2 suite). The isolated-mode check was not run because the authoring host had under 2 GB free RAM while Docker was running; the image is `python:3.12-alpine`, uses only the standard library, and the service makes no outbound calls at runtime.

Stages 2–4 were not attempted. The bands' review was not limited to the 3% shipped sample: Orbit Reviewer independently exercised validation order, auth/role rules, stale time, tokens and token history, idempotency replay/refusal/reuse, exposure lifecycle, plan rules, summary risk, export/import, restart persistence, concurrency, and the `world_1` simulator including the largest-volume quarter. Three blocking findings were rejected and fixed before approval. See `FACTORY.md`.

## Run Stage 1

From `stage-1/`:

```sh
docker build -t exposure-stage1 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage1
curl http://127.0.0.1:8080/health
```

`RUN.md` in `stage-1/` has the same command. The service reads `PORT` (default 8080) and keeps durable state under `/app/data`.

## Room and teamwork evidence

- **Room:** `Exposure Stage 1: Dark Factory run` — `22f05923-3df8-44c8-b9f5-9dad6260779a`
- **Human input:** exactly one dispatch message to `@Orbit Planner`; no steering, approvals, hints or reruns after dispatch.
- **Seat text messages in `room.json`:** Planner 3, Executor 4, Reviewer 4; reciprocal `@[[participant-id]]` exchanges exist (Planner → Executor; Executor ↔ Reviewer; Reviewer ↔ Planner, and Planner → Reviewer).
- **Commits on `main`:**
  - `8d4fbc8` — Orbit Executor: implement Stage 1 HTTP service with durable state and planner
  - `1895e9e` — Orbit Executor: reject overlong exposure limit values with validation_failed
  - `579f342` — Orbit Executor: accept pristine empty state in import validation
  - `4185d6e` — Orbit Executor: speed up plan evaluation and export serialization
- The reviewer's three rejections and the executor's fixes are in the room log and in the Git history above.

## Links

- Repository: `https://github.com/Vyacheslav-Derybin/orbit-factory-exposure`
- Video (unlisted): `https://youtu.be/wqRgFb3s14Y`; local copy in `demo.mp4`.
- Presentation: `presentation.pdf`.
