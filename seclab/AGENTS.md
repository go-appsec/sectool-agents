# seclab AGENTS.md

Go harness that stands an application up inside a disposable QEMU lab VM and runs the same worker/verifier/director loop as the other harnesses against it. The shared agent contract and cross-harness invariants live in the root `AGENTS.md`.

The module depends on the sibling `secagent` module through a local `replace`, so builds only work from a checkout that holds both.

## Commands

The module lives in this directory. Run from here, or use `make -C seclab ...` from the root.

| Task | Command |
|------|---------|
| Build the binary | `make build` (outputs `bin/seclab`) |
| Run all Go tests | `make test` (race + cover) |
| Lint | `make lint` (root `.golangci.yml` + `go vet`) |
| Single test | `go test ./pkg/loop -run TestApplyPlan` |
| Author a labdef | `seclab init [dir]` (the LLM author REPL, with `/smoke`) |
| Run a lab | `seclab run --labdef <file> [--model <model>]` |

- `go generate ./pkg/box/` must run after editing the box source files the bake hash covers (`TestBakeSourceHashMatchesDisk` fails otherwise).
- Integration tests under `pkg/box` and `pkg/bringup` need KVM and skip without it.

## Architecture

Reading any single file underspecifies the system. The layers, bottom up:

- **`pkg/labdef/`**: the lab definition YAML schema the user writes (or `seclab init` authors): parse, defaults, validation, review notes.
- **`pkg/box/`**: the QEMU substrate: golden image bake, box lifecycle, SSH control channel, SFTP transfer, port allocation, in-guest nftables network policy, the on-disk registry with sweep. `boxtest.FakeBox` is the scripted double, with a `ComposeModel` that models compose services, containers, files, and `pgrep`/`pkill` so service-name mistakes fail in unit tests.
- **`pkg/netpolicy/`**: the labdef network modes rendered into box policies (boot, warm, cut).
- **`pkg/bringup/`**: the deterministic bring-up replay (reset, source, build, networks, vantages, compose up, accounts, health, baseline) and the in-box sectool/OAST launch. `bringup.Executor` is the only replay entry point.
- **`pkg/operator/`**: the mutation vocabulary (`set_env`, `patch_file`, `cut_egress`, `recreate`, ...) with a model-facing `Specs()`/`Describe()`, the queue, and the executor that applies ops and ledgers them in `pkg/runstate`.
- **`pkg/evidence/`**: streams step logs, sectool flows, container logs, and artifacts into the run directory through a line-oriented redactor (`StreamRedactor`) that carries partial lines across chunks.
- **`pkg/oast/`, `pkg/mcpbox/`**: the in-box interactsh server and the SSH-forwarded sectool MCP connection (`Conn.Close` releases both the client and its forward).
- **Findings**: `pkg/verify` and the loop import the finding writer, dedup, merger, and candidates from `secagent/findings` directly. There is no local copy, change dedup or writer behavior there, never here.
- **`pkg/verify/`**: the verifier driver: substep loop, restore policy, harness stamping, weakening-only downgrade to hardening notes.
- **`pkg/roles/`, `pkg/labtools/`, `pkg/prompts/`**: role/phase tool gating (`roles.Registry.ToolDefs` is the enforcement point, every tool carries a JSON schema), the in-process tool handlers split by role surface, and the role prompts.
- **`pkg/loop/`**: the controller: recon, then iterations of autonomous worker turns → verification → direction → operator drain, with the shutdown ladder in `shutdown.go`. Tool sets bind with an explicit phase (`Bind(reg, act, phase, names)`), there is no ambient phase.
- **`pkg/author/`**: the `seclab init` REPL: an author role with its own tools (`read_file`, `run_command`, `ask_user`, `write_file`, `write_labdef`), approvals, staged ask gates, and `/smoke` replays through `bringup.Executor`. `write_file` is confined to `.seclab/` (the committable lab folder, with `/show` printing the labdef and `/reboot` dropping the smoke substrate) and needs no approval. This is the only labdef-authoring path: bring-up failures in `seclab run` exit with diagnostics and never enter an LLM repair loop.
- **`cli/`**: `bake`, `doctor`, `init`, `run`, `clean`, `loop`. `cli/loop.go` wires the loop, the shared chat client, and the cached sectool `Conn`.
