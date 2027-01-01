# AGENTS.md

Guidance for AI coding agents working in this repository. Each harness directory has its own AGENTS.md with commands and architecture, read it before working on that harness.

## Repo layout

This repo houses multiple agent harnesses that drive the external [`sectool`](https://github.com/go-appsec/toolbox) MCP server for autonomous security exploration. Each subdirectory is an independent harness with its own runtime and build:

- `secagent/`: Go agent targeting any OpenAI-compatible chat-completions endpoint. Module `github.com/go-appsec/sectool-agents/secagent`, Go 1.25+.
- `claude-controller/`: Python agent built on the Claude Agent SDK, authenticated through an existing `claude` CLI login (no API key).
- `seclab/`: Go harness that stands an application up inside a disposable QEMU lab VM and runs the same worker/verifier/director loop against it. Module `github.com/go-appsec/sectool-agents/seclab`, Go 1.26+, depends on the `secagent` module through a local `replace`.

Read the harness AGENTS.md before touching that harness: `secagent/AGENTS.md`, `claude-controller/AGENTS.md`, `seclab/AGENTS.md`.

## Root Makefile

Forwards to the harnesses, it builds nothing itself:

- `make secagent-build` / `secagent-clean` / `secagent-test` / `secagent-lint` → `secagent/`
- `make seclab-build` / `seclab-clean` / `seclab-test` / `seclab-lint` → `seclab/`
- `make build` / `clean` / `test` / `lint` run both Go harnesses; `test` also runs the `claude-controller` tests

Both build targets copy the binary to the repo root `bin/`.

Per-harness commands live in each harness's AGENTS.md.

## Shared agent contract

All harnesses implement the same contract: worker agents report finding candidates, a verifier reproduces and files them, and a director plans the next iteration, over phase-gated tool surfaces. Behavior changes that are not language-specific should land in every harness.

These invariants must stay aligned. When you change one of them in one harness, update the others in the same change:

- **Phase tool gating**: tools called in the wrong phase are rejected with an `is_error` response.
- **Premature-done guard**: `end_run`/`done` is rejected before iteration 5 (`MIN_ITERATIONS_FOR_DONE`) when zero findings have been filed, because models confuse `done` with `direction_done` early on.
- **Autonomous budget**: integer 1-20, default 8.
- **Substep caps**: verification 6, direction 4. Worker count capped at 5.
- **Stall thresholds**: 3 silent escalations trigger a director warning, 4 force a stop.
- **Finding output format**: `finding-NN-<slug>.md` with the same section list ending in a Verification section.
- **Startup sectool check**: each harness accepts `--sectool-bin` and resolves the binary in its version-check entry point, the single place that exits when no usable binary is found. It probes `--mcp-port` for an existing server, then warns on a stale binary (latest release fetched from the Go module proxy, cached in the harness's state file under `sectool_version_check`). A strictly newer release is fatal only when the harness is about to spawn `sectool` itself.

Each harness's README documents its flag set, dedup pipeline, and shutdown ladder in detail. Read it before changing orchestrator behavior.

## Go code style (secagent, seclab)

- Use `var` style for zero-value initialization: `var foo bool`, not `foo := false`
- Comments are concise short phrases, only when they add non-obvious context
- Godocs describe inputs and outputs, not the implementation
- Follow existing naming conventions and neighboring code style

### Collection handling

Reach for stdlib `slices`/`maps`/`strings` and `github.com/go-analyze/bulk` before writing a manual loop:

- **Clone**: `slices.Clone` / `maps.Clone`, not `make` + `copy` for whole-slice clones
- **Filter**: `bulk.SliceFilter` (or `bulk.SliceFilterInPlace` when the caller does not reuse the input)
- **Slice → set**: `bulk.SliceToSet`, membership tested with comma-ok
- **Map keys/values**: `bulk.MapKeysSlice` / `bulk.MapValuesSlice`, not a range-and-append loop
- **Membership**: `slices.Contains` for comparable elements, `slices.ContainsFunc` otherwise
- **Sort with comparator**: `slices.SortFunc` / `slices.SortStableFunc`, not `sort.Slice`

## Go testing (secagent, seclab)

- One `_test.go` file per implementation file that requires testing
- One `func Test<FunctionName>` per target function, table-driven or `t.Run` cases
- Test case names are 3-5 words, lower case with underscores
- `t.Parallel()` at test function start when there is no shared state, never inside cases
- `t.TempDir()` for isolated directories, `t.Context()` for I/O timeouts, `t.Cleanup` for cleanup
- Assertions via testify: `require` for setup, `assert` for assertions, no messages unless they add context
- No `time.Sleep`, use `require.Eventually` or deterministic triggers
- Tests never touch the network or a real LLM endpoint

Harness-specific test doubles are described in each harness's AGENTS.md.
