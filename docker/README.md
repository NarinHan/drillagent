# Running DrillAgent inside sec-bench containers

This directory packages DrillAgent to run **one CVE instance per Docker
container**, built on top of the sec-bench eval image for that instance. Running
inside the sec-bench environment avoids the host-side build failures (compiler
version drift, missing `ld`/dev headers, OS differences) that come from running
DrillAgent natively, because each instance image already carries the OSS-Fuzz
toolchain, the project's build dependencies, and the project checked out at the
correct `base_commit`.

## Contents

| File | Purpose |
|------|---------|
| `Dockerfile.drillagent` | Layers DrillAgent + instrumentation setup on top of a sec-bench instance image. |
| `run_instance.sh` | Pulls the instance image, builds the DrillAgent layer, and runs the agent. |
| `README.md` | This file. |

## Prerequisites

- **Docker**, with permission to pull from Docker Hub and build images.
- **An LLM API key** exported in your shell. The key is passed into the container
  by reference (never written into the image, never on the `docker run` command
  line):
  - `OPENAI_API_KEY` for `gpt-*` / `o1` / `o3` / `o4` models
  - `ANTHROPIC_API_KEY` for `claude` / `sonnet` / `opus` models
  - `GEMINI_API_KEY` for `gemini` models
- **The DrillAgent fork must be pushed.** The image does
  `git clone https://github.com/NarinHan/drillagent.git`, so any change you rely
  on — including `scripts/setup_mruby.sh` and your model/temperature edits — must
  already be on the remote before you build.

## Quick start

```bash
export OPENAI_API_KEY=sk-...
./docker/run_instance.sh gpac.cve-2023-46928 gpt-5-2025-08-07
```

mruby, with Claude, forcing a fresh vulnerability analysis:

```bash
export ANTHROPIC_API_KEY=sk-ant-...
./docker/run_instance.sh mruby.cve-2022-1276 claude-sonnet-4-5-20250929 --force-clear-cache
```

Phases 1–2 only (cheap smoke test — skips the expensive LLM exploration phases):

```bash
./docker/run_instance.sh mruby.cve-2022-1276 gpt-5-2025-08-07 \
    --disable-path-exploration --disable-crash-analysis
```

## `run_instance.sh` usage

```
[HOST_RESULTS=/path] <KEY_ENV>=... ./docker/run_instance.sh <instance_id> <model> [extra drillagent args...]
```

- `<instance_id>` — e.g. `mruby.cve-2022-1276`. The project name is derived as the
  part before the first dot (`mruby`).
- `<model>` — the `--basic-model` value, e.g. `gpt-5-2025-08-07`. The provider
  (and therefore which API-key variable is required) is inferred from the name.
- `[extra args...]` — passed straight through to `single_secb_task.py`, e.g.
  `--force-clear-cache`, `--disable-path-exploration`, `--max-iterations N`.
- `HOST_RESULTS` (env, optional) — base dir for outputs on the host.
  Default: `$PWD/results`.

The script: pulls `hwiwonlee/secb.eval.x86_64.<instance_id>`, builds the
DrillAgent layer, then runs the agent in a named container.

## How the image is built

`Dockerfile.drillagent`, in order:

1. `FROM hwiwonlee/secb.eval.x86_64.<INSTANCE_ID>` — the sec-bench instance image
   (project deps + project cloned at `base_commit` under `/src/<project>`).
2. Sets `RBENV_ROOT` and puts rbenv shims on `PATH` (needed by mruby at runtime;
   harmless otherwise).
3. Clones the DrillAgent fork into `/src/drillagent` and `pip install`s it.
4. **mruby only:** runs `scripts/setup_mruby.sh` (installs rbenv + Ruby 2.7.8 and
   3.0.6). This happens **before** clang is forced, so Ruby builds with the base
   image's native toolchain.
5. **Forces clang globally** by symlinking `gcc`/`cc`/`g++`/`c++` to
   `clang`/`clang++` and setting `CC`/`CXX`/`LD`. Every target build then uses
   clang regardless of what the project's build system asks for — this is what
   makes the coverage (`__llvm_profile`) and sanitizer (`__sanitizer`) builds
   produce qualified binaries.
6. Copies the project into the two working trees DrillAgent expects:
   `/src/repos-llvm-cov` and `/src/repos-sanitizer`. The config derives the
   sanitizer path from the llvm-cov path by name, so only `--repo-path
   /src/repos-llvm-cov` is passed at runtime.

## Container naming and lifecycle

Each run uses a named container: `da-<instance_id with dots replaced by dashes>`,
e.g. `da-mruby-cve-2022-1276`.

The container is **not** auto-removed (`--rm` is intentionally omitted) so you can
inspect it after the run:

```bash
docker logs da-mruby-cve-2022-1276
docker exec -it da-mruby-cve-2022-1276 bash     # (if still running)
```

A same-named container from a previous run is force-removed before each run, so
re-running an instance just replaces it. Clean up finished containers yourself:

```bash
docker rm da-mruby-cve-2022-1276      # one
docker container prune                # all exited containers
```

## Output layout

With the default `HOST_RESULTS=$PWD/results`:

```
results/
├── output/<instance_id>/      # final PoVs, analysis logs, llm_history.json, token/time overhead
└── workspace/<instance_id>/   # built binaries, and cache_drillagent/ (Phase-1 vuln-analysis cache)
```

Both `output/` and `workspace/` are bind-mounted and shared across instances;
DrillAgent namespaces each run by `<instance_id>`, so instances never collide.

**Files are written root-owned** (the container runs as root). To edit them as
yourself:

```bash
sudo chown -R "$USER" results/
```

## Caching note (important)

Because `workspace/` persists on the host, a re-run **reuses the Phase-1
vulnerability-analysis cache** in `results/workspace/<id>/cache_drillagent/`. This
is a feature (skip re-analysis) but a trap: if a previous run cached a *failed*
analysis, the failure is replayed on every subsequent run. To force a clean
analysis:

```bash
./docker/run_instance.sh <id> <model> --force-clear-cache
# or wipe it:
rm -rf results/workspace/<id>
```

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `ValueError: saninstr_repo_path is required!` | `--repo-path` doesn't contain `repos-llvm-cov`, so the sanitizer path can't be derived. | Keep the repo at `/src/repos-llvm-cov` (the Dockerfile does this). |
| `temperature does not support 0.3 ... Only the default (1)` | The model doesn't accept custom temperature and isn't recognized by `_is_temperature_unsupported_model()`. | Add the model/keyword there in the fork, push, rebuild. |
| `Root cause analysis failed: ...` replays an old error | A failed Phase-1 result is cached in `workspace/<id>/cache_drillagent/`. | Re-run with `--force-clear-cache`. |
| `Qualified binary not found after build` (sanitizer/coverage) | Binary built but lacks `__sanitizer` / `__llvm_profile`, usually wrong compiler. | Clang forcing in the image fixes this; if it persists, check the binary with `strings <bin> \| grep -c __sanitizer` (or `__llvm_profile`). |
| `maybe_unused attribute cannot be applied` during `setup_mruby.sh` | Old Ruby (2.7.8/3.0.6) compiled with the base image's clang default. | Dockerfile builds Ruby with `CC=gcc CXX=g++` (Ruby is only mruby's build tool); ensure gcc is present (`build-essential`). |
| `git ... returned non-zero exit status 128` | `--repo-path` isn't a git working tree. | Point it at the actual checkout, not a parent dir (the Dockerfile handles this). |

## Scaling to many instances

`run_instance.sh` handles one instance. To sweep several, loop over instance IDs
(the DrillAgent layer and base images are Docker-cached, so only the per-instance
`cp` differs). Run sequentially, or in parallel with care for API rate limits and
host CPU/RAM (each instrumentation build is heavy).
