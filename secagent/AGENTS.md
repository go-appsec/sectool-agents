# secagent AGENTS.md

Go agent targeting any OpenAI-compatible chat-completions endpoint. The shared agent contract and cross-harness invariants live in the root `AGENTS.md`.

## Commands

The module lives in this directory, not at the repo root. Run from here, or use `make -C secagent ...` / `go ... -C secagent` from the root.

| Task | Command |
|------|---------|
| Build the binary | `make build` (outputs `bin/secagent` here and at the repo root) |
| Run all Go tests | `make test` (race + cover) |
| Coverage HTML | `make test-cover` |
| Lint | `make lint` (golangci-lint + `go vet`) |
| Benchmarks | `make bench` |
| Single test | `go test ./orchestrator -run TestVerifyDrain` |
| Single subtest | `go test ./orchestrator -run TestVerifyDrain/dismiss_then_done` |
| Single package, verbose | `go test -v -race ./agent` |

## Architecture

Reading any single file underspecifies the system, the multi-agent orchestration crosses package boundaries:

- **`main.go`**: flag parsing, MCP server bring-up (or attach), agent-factory wiring, signal handling, `orchestrator.Controller.Run`.
- **`orchestrator/`**: the per-iteration state machine. `controller.go` owns the outer loop, iterations run autonomous worker turns → verification → direction. Phase-gated tools enforce that each role stays in lane. Key flows live in `autonomous.go` (worker drain), `verify.go` (verifier drain across substeps), `direct.go` + `director_chat.go` (per-worker decision sub-phase + synthesis sub-phase), `retire.go`, `stall.go`, `narrator.go`. Prompts live in `orchestrator/prompts/`. The finding pipeline is imported from `findings/` through the type aliases in `findings_alias.go`.
- **`findings/`**: the finding writer (title-slug + endpoint canonicalization + LLM soft-match, hardening-note tier), candidate pool, dedup reviewers and verdict parsing, async merger, and flow-ID extraction. Shared with `seclab`, which imports it directly. Findings carry optional lab attribution (harness context, exec records, flow IDs) that secagent leaves zero, so the on-disk format is unchanged. Change dedup or writer behavior here, never in a copy.
- **`agent/`**: the LLM-facing side. `agent.go` defines the `Agent` / `Phase` / `ToolHandler` contracts. `sdkclient.go` implements the wire client over the ajent `llm` SDK (both dialects behind one adapter), `chattypes.go` holds the shared chat types, `pool.go` gates concurrency. `DrainBounded` runs on `llm/loop`: `looptranscript.go` converts `History` to the kernel's `Transcript` at the boundary (results fan out to one stored entry per block), `openai_agent.go` maps the callbacks, tool wrapper, repair/fuzzy/unknown planning, overflow recovery and compaction onto the kernel's hooks, `telemetry.go` keeps `OnRequestStart`/`OnRequestEnd` firing per attempt on the provider path. `compact.go` / `compactor.go` / `history.go` manage per-agent message history with watermark-driven compaction, sized via `tokens.go` over `llm/tokens`. `reasoning.go` / `think.go` handle reasoning blocks. `repair.go` repairs malformed tool arguments, `retry.go` names the error taxonomy (the kernel's `llm.Recoverable` decides drain retries), `filter_errors.go` strips tool-error noise from summary prompts, `fake_agent.go` is the canonical scripted agent for orchestrator tests.
- **`history/`**: long-term per-worker memory: `chronicle.go` is the persistent investigative chronicle that survives across iterations, `compactor.go` / `distill.go` / `summarize.go` produce LLM-driven summaries, `prune.go` / `self_prune.go` apply size-driven pruning, `llmexec.go` is the small LLM dispatcher used by these.
- **`mcp/`**: JSON-RPC client to `sectool mcp`, turns sectool tool definitions into `agent.ToolHandler`s wired through to the orchestrator's per-tool timeout and parallelism caps.
- **`config/`**: flag parsing + validation (caps `--max-workers` at 5, autonomous budget at 1-20, etc.).
- **`sectoolcheck/`**: startup presence + best-effort staleness check on the external `sectool` binary. Fetches the latest release from the Go module proxy (no `go` toolchain dependency), caches through the `state/` package. Stale-binary is fatal only when secagent is about to spawn `sectool` itself (informational in MCP-attach mode).
- **`state/`**: generic on-disk JSON state shared across runs, with per-feature `omitempty` fields. Today only `sectool_version_check`, designed so new per-agent state lands here without migrations. Atomic tmp+rename saves.
- **`cli/`**: terminal color helpers used by the narrator.
- **`util/`**: small string, JSON, file, and HTTP helpers.

Everything that drives an LLM call is funnelled through the `Agent` interface. The orchestrator builds agents through an `AgentFactory` (`OpenAIFactory`) so tests can substitute `FakeAgent` and exercise full phase logic without an LLM. A separate **log model** (`--log-model`) drives the narrator, it shares the client pool and only the model identifier differs per request. Candidate-dedup and async-merge classification deliberately stay on the main model (the log model produced too many false-merge verdicts).

The recon-pass mechanics, `autonomous_budget` semantics, dedup pipeline, candidate/finding linkage rules, premature-`end_run` guard, and graceful-shutdown ladder are documented in `README.md`, read it before changing orchestrator behavior.

## Testing

Follows the root Go testing conventions. Harness-specific doubles:

- `agent.FakeAgent` is the canonical scripted agent for orchestrator tests, pre-program assistant turns, tool calls, and errors so the verification/direction/autonomous drivers run without an LLM.
- `history/testhelpers_test.go` shares helpers for history-package tests.
