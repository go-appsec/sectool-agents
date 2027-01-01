# claude-controller AGENTS.md

Python single-process orchestrator built on the Claude Agent SDK, flatter than `secagent/`: every module sits at the package root. The shared agent contract and cross-harness invariants live in the root `AGENTS.md`.

Authenticates via the Claude Code CLI's OAuth, there is no API key flag. The `claude` binary on `PATH` must already be logged in.

## Commands

No Makefile. Run from this directory.

| Task | Command |
|------|---------|
| Install deps | `pip install -r requirements.txt` |
| Run all tests | `python -m unittest discover tests` |
| Single test module | `python -m unittest tests.test_findings` |
| Single test class/method | `python -m unittest tests.test_findings.FindingWriterTests.test_dedup` |
| Run the controller | `python controller.py --prompt "..." [flags]` |

## Architecture

- **`controller.py`**: main orchestrator loop (`asyncio`). Implements the three-phase iteration: per-worker autonomous run → verification (multi-substep, plus one mandatory self-review substep) → direction (multi-substep). Owns MCP bring-up/attach, signal handling, and the verifier/director phase drivers + prompt formatting. Every billed API submission must go through `submit_query(client, prompt)` (defined in `runtime.py`), never call `client.query` directly or the spacebar pause will leak (a unit test in `tests/test_pause.py` enforces this, the audit scans `controller.py`, `worker.py`, and `runtime.py`).
- **`worker.py`**: SDK-client lifecycle and worker subsystem. Defines `ManagedSDKClient` (runs each `ClaudeSDKClient` in its own asyncio task to isolate the SDK's anyio cancel scopes), `WorkerState`, `collect_worker_turn`, the autonomous loop (`run_worker_until_escalation`, `run_all_workers_until_escalation`), recovery helpers (`attempt_worker_recovery`, `attempt_client_recovery`, `reset_orchestrator_client`), and `synthesize_and_teardown_recon`. Has one lazy import of `_build_worker_continue_prompt` from `controller.py` to avoid a module cycle.
- **`runtime.py`**: shared runtime primitives: `log`, the `_pause_gate` event + `submit_query` chokepoint, `engage_rate_limit_pause`, `toggle_pause`, the `InflightRegistry`, the `StatusBar` ANSI scroll-region status line, and `_clear_leaked_cancellations`. Both `controller.py` and `worker.py` import from here, nothing in `runtime.py` imports from the project.
- **`keypress.py`**: TTY-only spacebar listener (`/dev/tty` in cbreak mode) used by the pause feature, returns `None` when no controlling terminal is available.
- **`tools.py`**: defines the in-process SDK MCP tool servers (`worker_tools` exposing `report_finding_candidate`, `orch_tools` exposing the phase-gated verifier and director surfaces). Tool handlers append to in-process queues, the controller drains them between substeps. Phase gating happens here.
- **`findings.py`**: finding file writer with title-slug + canonicalized-endpoint dedup and pending-candidate tier matching (`match_pending_candidates`). Mirrors the heuristics in secagent's `findings/` package.
- **`version_check.py`**: startup presence + best-effort staleness check on the external `sectool` binary, mirrors secagent's `sectoolcheck/`. Fetches the latest release from the Go module proxy (`proxy.golang.org`, no `go` toolchain dependency), caches through the `state` module.
- **`state.py`**: generic on-disk JSON state shared across runs (mirrors secagent's `state/`). Single dict on disk with per-feature top-level keys, atomic tmp+rename saves, missing/corrupt files read back as `{}`.
- **`config.py`**: CLI argument parsing + the `MODEL_MAP` from short names (`sonnet`/`opus`/`haiku`) to actual Claude model IDs. Update this map when a new Claude model is released.
- **`prompts/`**: system prompts for the three roles (`worker.py`, `orchestrator_verifier.py`, `orchestrator_director.py`).
- **`tests/`**: `unittest`-based smoke tests using a scripted fake `ClaudeSDKClient`, no network and no real SDK calls. `tests/conftest.py` puts the parent directory on `sys.path` for unittest discovery, it is not pytest config.

## Testing

Stdlib `unittest` only, no pytest and no pytest-asyncio (async coroutines are driven via `asyncio.run(coro)` inside the test method, so plain `python -m unittest` is enough):

- One test class per target unit with descriptive `test_<short_snake_case>` method names
- Use the scripted fake `ClaudeSDKClient` pattern from `tests/test_controller_loop.py` for new orchestrator-loop coverage, do not call the real SDK or the network
