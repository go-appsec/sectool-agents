# seclab

[![license](https://img.shields.io/badge/license-MIT-blue.svg)](../LICENSE)
[![Vibe-Scale 4.0(V2|U2|T1): Vibed code with gaps](https://img.shields.io/badge/Vibe--Scale%204.0(V2%7CU2%7CT1)-Vibed%20code%20with%20gaps-ff7f0e)](https://github.com/vibesdk/vibe-scale/blob/main/README.md)

seclab is a virtualized security testing harness: you give it an application and instructions for how to stand it up locally, and it brings the app up inside an isolated lab, then runs autonomous agents that iteratively test it with a security focus. Each lab is a disposable QEMU VM running docker, so the agents are free to break the app, recreate it, and retry from a clean state, or to reconfigure it in deliberately weakened ways to reach deeper attack surface without ever reporting that weakened setup as a finding.

## When to use

Use `seclab` when you want autonomous security exploration against an application the harness can stand up and control. It is a good fit when:

- **Your application is local or easy to run in a container.** This includes shapes a proxy-only setup cannot reach, since the lab runs the app itself and agents test from multiple vantages.
- **You want long-running, low-attention runs.** Slower per-iteration, but more permutation testing with less human involvement.
- **You want more dangerous or destructive testing.** The lab is disposable, so agents can break the app and retry from a clean state.

## Quickstart

Prerequisites:

- `qemu-system-x86_64`, `qemu-img` (KVM access required, add yourself to the `kvm` group)
- `genisoimage` or `xorriso` (seed ISO generation)
- `sectool` and `interactsh-srv` on `PATH`, or `--sectool-bin` / `--interactsh-bin`
- `seclab/toolkit:latest` built once with `docker build -t seclab/toolkit:latest seclab/images/toolkit`, used by the examples and by labdefs the author writes. Any image with `/bin/sh` and `sleep` works as a vantage. The toolkit adds curl, jq, python3, playwright and RE tools.
- Go 1.26+ to build. The module depends on the sibling `secagent` module through a local `replace`, so build from a checkout that has both.

```sh
make build                                        # or: go build -o bin/seclab ./cmd/seclab
bin/seclab bake                                   # one-time golden image bake
bin/seclab doctor                                 # verify host capabilities
bin/seclab run --labdef examples/compose-only/labdef.yaml
bin/seclab run --labdef examples/sample-vulnerable-app/labdef.yaml --model <model>
bin/seclab init my-app                            # author .seclab/seclab.yaml plus generated packaging with the LLM author REPL
bin/seclab run --labdef my-app/.seclab/seclab.yaml --model <model>
```

## Workflow

1. **Author** the lab definition with `seclab init`. The author role reads your
   instructions and repo evidence, and synthesizes missing packaging (compose
   file, Dockerfile, scripts) with `write_file` under `.seclab/` when the app
   has none. `/smoke` replays the labdef through the real bring-up executor on
   a booted box, and each replay tears the previous one down so it starts
   deterministically. `/show` prints the current labdef and `/reboot` drops the
   smoke box so the next `/smoke` boots fresh. Commit the `.seclab/` lab files
   (labdef, compose, Dockerfile, scripts); REPL scratch (`.seclab/examples/`,
   `.seclab/smoke/`, the draft) stays git-ignored. Typed lines reach the
   author at any time.
2. **Run** with `seclab run --labdef <file>`. Without `--model` the run is the deterministic bring-up only. With `--model`, bring-up goes green first and the testing loop follows: recon, then iterations of worker turns, verification, direction, and the operator drain.
3. Bring-up failures in `seclab run` exit with the failing step, its kind, and the log tail. Fix the labdef (or re-run `seclab init` on it): there is no in-run repair loop, the labdef is validated before any agent runs.

## CLI

| Command | Purpose |
|---------|---------|
| `bake` | Build or refresh the golden image |
| `run` | Bring a lab up in a box, running the testing loop with `--model` |
| `init` | Author a lab definition interactively with an LLM |
| `doctor` | Check host capabilities for running boxes |
| `clean` | Sweep leaked VMs and remove old run directories |
| `version` | Print the version |

**`run` flags**

| Flag | Default | Description |
|------|---------|-------------|
| `--labdef` | - | **Required.** Lab definition file |
| `--model` | - | Chat model for the LLM roles (empty keeps the run deterministic) |
| `--base-url` | - | OpenAI-compatible endpoint (default the provider default) |
| `--api-key` | - | Model API key (or `$OPENAI_API_KEY`) |
| `--network` | (labdef) | Network mode override: `isolate`, `open`, `pre-run`. `pre-run` pulls nothing in the box: every image is seeded from the host docker daemon (`docker save` → push → `docker load`), so pull each image once on the host first |
| `--out` | `seclab-runs` | Run output directory |
| `--memory` | box default | Box memory in MiB |
| `--cpus` | box default | Box vCPUs |
| `--max-workers` | `1` | Concurrent worker cap, 1-5 |
| `--autonomous-budget` | `8` | Worker turns per activation, 1-20 |
| `--max-iterations` | `20` | Testing iteration cap |
| `--max-context` | `200000` | Context window in tokens per role agent, driving compaction |
| `--per-tool-timeout` | `5m` | Per-tool-call timeout |
| `--restore-policy` | `auto` | Baseline restore policy: `auto` restores when a pending candidate's variant differs from the lab, the lab diverged from baseline, or raw exec ran since the last restore; `iteration` restores at the start of each verification pass when mutations are active since baseline; `always` restores every pass; `never` disables all restores including verifier clean-reproduce requests |
| `--wait` | `false` | Keep the lab up after bring-up goes green and wait for a signal before teardown |
| `--auto-bake` | `true` | Bake the golden image automatically when missing |
| `--sectool-bin` | resolved | Host sectool binary |
| `--interactsh-bin` | resolved | Host interactsh-srv binary (default next to sectool) |
| `--cache-dir` | `$SECLAB_CACHE` | Cache directory |

`clean` also accepts `--retention` (default `168h`, 7 days) for how old a run directory must be before removal.

**`bake` flags**

| Flag | Default | Description |
|------|---------|-------------|
| `--cache-dir` | `$SECLAB_CACHE` | Cache directory |
| `--memory` | `2048` | Memory for the bake VM, MiB |
| `--cpus` | `2` | Bake VM vCPUs |
| `--probe` | `true` | Boot the golden image once to verify it reaches SSH with docker up |

**`doctor` flags**

| Flag | Default | Description |
|------|---------|-------------|
| `--probe` | `false` | Also boot the golden image once (expensive); skipped when the `.probed` marker for this image already exists |
| `--cache-dir` | `$SECLAB_CACHE` | Cache directory |
| `--sectool-bin` | resolved | Host sectool binary |
| `--interactsh-bin` | resolved | Host interactsh-srv binary (default next to sectool) |

**`clean` flags**

| Flag | Default | Description |
|------|---------|-------------|
| `--cache-dir` | `$SECLAB_CACHE` | Cache directory |
| `--retention` | `168h` | Remove run directories older than this |

`clean` sweeps the cache's run registry (killing leaked VMs and reaping disks) and removes old run directories under the cache; it does not touch `--out` evidence directories.

**`init` flags**

| Flag | Default | Description |
|------|---------|-------------|
| `--instructions` | - | Markdown file with the user's instructions |
| `--out` | `.seclab/seclab.yaml` | Lab definition output path, relative to `[dir]` |
| `--attach` | - | Host-side sectool MCP URL to attach at start |
| `--i-trust-author-commands` | `false` | Allow `/approvals off` (run_command without y/n) |
| `--model` | - | **Required.** Chat model for the author role |
| `--base-url` | - | OpenAI-compatible endpoint (default the provider default) |
| `--api-key` | - | Model API key (or `$OPENAI_API_KEY`) |
| `--cache-dir` | `$SECLAB_CACHE` | Cache directory |
| `--memory` | box default | Box memory in MiB |
| `--cpus` | box default | Box vCPUs |
| `--max-context` | `131072` | Context window in tokens for the author agent |
| `--per-tool-timeout` | `30m` | Per-tool-call timeout (author tools run builds and smoke replays) |
| `--sectool-bin` | resolved | Host sectool binary |
| `--interactsh-bin` | resolved | Host interactsh-srv binary (default next to sectool) |
| `--auto-bake` | `true` | Bake the golden image automatically when missing |

**REPL commands**

| Command | Purpose |
|---------|---------|
| `/approvals on\|off` | Toggle run_command y/n approval (needs `--i-trust-author-commands` for off) |
| `/attach <url>` | Attach a host-side sectool MCP server |
| `/detach` | Detach the attached MCP server |
| `/examples add <path>` | Record a recon example file (HAR, walkthrough) |
| `/write` | Ask the author to emit the labdef now |
| `/validate` | Re-validate the labdef and print the review checklist |
| `/show` | Print the current labdef |
| `/reboot` | Drop the smoke box so the next `/smoke` boots fresh |
| `/smoke` | Replay the labdef through bring-up on a booted box |
| `/quit` | Exit the REPL |
| `! <cmd>` | Run a host command yourself; output is staged for the author |

`run_command`'s host env is scrubbed of credential-bearing variables, so dependency installs and builds belong in the labdef's `build:` steps (in-box) instead. Bring-up pulls every compose and vantage image during the warm phase, before egress is cut, so `build:` needs no pull commands.

## Findings

Filed findings are written as markdown files under the run directory (`seclab-runs/run-<id>/findings/` by default), using the same `finding-NN-<slug>.md` format, dedup pipeline, and async merges as `secagent`. Each file has Title, Severity, Affected Endpoint, Description, Reproduction Steps, Evidence, Impact, and a **Verification** section in which the verifier records how it reproduced the issue.

Candidates that only reproduce because of an intentional weakening or demo entry from the labdef ledger are downgraded to `hardening-NN-<slug>.md` notes in the same directory. They capture the hardening opportunity without counting as a finding against the app.

