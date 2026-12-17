# Review findings from the submitted run

These excerpts are copied from Orbit Reviewer's verdict messages in the runner's private logs for the submitted room. The complete room download is `room.json`; the resulting fixes are commits on `main`.

## Rejection 1 — revision `8d4fbc8`

```text
Finding (blocking) on revision `8d4fbc8` - `stage-1/app.py:get_exposures`:
- Observed: 500 {"error":{"code":"internal_error","message":"Exceeds the limit (4300 digits) for integer string conversion..."}}
  for GET /exposures?limit=<5000 digits>.
- Expected requirement: a limit outside 1-500 is 422 validation_failed. A 500 is never valid.
- What must change: handle arbitrarily long digit strings before/without raising from int() in
  get_exposures limit parsing, so every limit outside 1-500 returns 422 validation_failed and changes nothing.

Everything else I checked passed: stage_1 sample tests 8/8; independent probes for reset/auth/check order/
versions/ranges/stale/idempotency/exposures/summary/plans/state bands/export-import; world_1 simulator audits
on seeds 1/2/3 and the largest volume; 50 concurrent mixed requests; SIGKILL restart and import persistence.

HANDOFF: orbit-executor
```

Fix commit: `1895e9e` — *Reject overlong exposure limit values with validation_failed*.

## Rejection 2 — revision `1895e9e`

```text
Found one state-transfer failure in revision `1895e9e0fbdb24c835ba2824d18c77937c7b26fe` (`stage-1/app.py`).

Failure: export of a freshly started, never-reset service cannot be imported
- Observed: GET /_test/export -> 200 with the service's own document (empty tokens, empty collections).
  POST /_test/import with that exact returned document -> 422 validation_failed.
- Expected: a document the service produced must import with 204 and restore the pristine state.
- Cause: validate_snapshot requires non-empty feed/scanner/ops tokens and tokens entries in the pristine empty state.

Everything else independently checked passed ... sample suite 8/8 ... 20/30-way concurrency.

HANDOFF: orbit-executor
```

Fix commit: `579f342` — *Accept pristine empty state in import validation*.

## Rejection 3 — revision `579f342`

```text
Reviewed committed revision `579f3424e16811a4a3cc9a33a32f56a88867e5eb`.

Open findings (resource limits, §2):
1. POST /plans exceeds the 1 s per-request timeout on a valid dataset within the §2 data volume.
   Observed: import 204 / plan status 201 seconds 2.356 upgrades 300.
   Dataset: 300 deployments, 1 package, 300 releases, 200 advisories, 60,000 open exposures.
2. GET /_test/export exceeded 1 s after a full 180-day largest quarter.
   Observed: export 200 1.026s bytes 12611306 with 22,910 exposures and 8,518 idempotency entries.
   Must change: avoid duplicate serialization/deepcopy on export; share per-package/target analysis in planning.

HANDOFF: orbit-executor
```

Fix commit: `4185d6e` — *Speed up plan evaluation and export serialization*.

## Approval — revision `4185d6e`

```text
Approved revision: `4185d6ea1daeb9ba6d0274499e26616f2457b4e3` (working tree clean, stage-1/ only).

Checks run and outcomes
- Sample suite: 8 passed.
- Independent API probe covering validation/order, auth/roles, tokens/rotation, idempotency success + refusals + reuse,
  exposures/lifecycle/reopen/fix-by, pagination/team isolation, changes, plans/windows/slots, summary/weights,
  exploited/overdue, export/import and invalid-import immutability -> ALL PROBES OK.
- world_1: 3 medium quarters OK; largest volume quarter (300 deployments, 20 teams, 100 packages, 600 advisories,
  180 days) OK, 10,360 calls, slowest request 0.055 s.
- Largest-state transfer: health 0.53 s, export 12,240,471 bytes in 0.156 s, import 204 in 0.937 s, re-export identical.
- Persistence: hard kill + restart, idempotent replay, token history, post-import restart, invalid import immutability -> OK.
- Concurrency: 50-thread same-key, different-key, mixed reads/scans, concurrent plans, 50 concurrent reads -> OK.

Residual limitations
- Docker build/runtime could not be executed in this session: Docker daemon pipe unavailable.
- A single global state lock serializes writes/reads; measured latency well within limits at largest volume.
```

The Docker image was built and checked after the room closed: `python -m harness run --track exposure --repo C:\band-work\submission --stage 1` reported `stage 1: pass`, `stage 2: fail`, `claimed stage: 1 on the shipped checks`.
