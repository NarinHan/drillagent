#!/usr/bin/env bash
#
# run_instance.sh - build a per-instance DrillAgent image on top of the
# sec-bench eval image and run the agent inside it.
#
# Usage:
#   OPENAI_API_KEY=... ./docker/run_instance.sh <instance_id> <model> [extra drillagent args...]
#
# Examples:
#   OPENAI_API_KEY=sk-... ./docker/run_instance.sh gpac.cve-2023-46928 gpt-5-2025-08-07
#   ANTHROPIC_API_KEY=sk-ant-... ./docker/run_instance.sh mruby.cve-2022-1276 \
#       claude-sonnet-4-5-20250929 --force-clear-cache
#
# Container name:  da-<instance_id with dots -> dashes>  (e.g. da-mruby-cve-2022-1276)
# Host outputs:    ./results/output/<instance_id>/  and  ./results/workspace/<instance_id>/
#                  (override the base dir with HOST_RESULTS=/some/path)
set -euo pipefail

INSTANCE_ID="${1:?usage: run_instance.sh <instance_id> <model> [extra args]}"
MODEL="${2:?usage: run_instance.sh <instance_id> <model> [extra args]}"
shift 2

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="${INSTANCE_ID%%.*}"                    # mruby.cve-2022-1276 -> mruby
IMAGE="drillagent/${INSTANCE_ID}"
CONTAINER_NAME="da-${INSTANCE_ID//./-}"         # mruby.cve-2022-1276 -> da-mruby-cve-2022-1276
HOST_RESULTS="${HOST_RESULTS:-$PWD/results}"    # shared base; output/ and workspace/ go under it

# Which key env var does this model need?
case "$MODEL" in
  *gpt*|*o1*|*o3*|*o4*)     KEY_ENV=OPENAI_API_KEY ;;
  *claude*|*sonnet*|*opus*) KEY_ENV=ANTHROPIC_API_KEY ;;
  *gemini*)                 KEY_ENV=GEMINI_API_KEY ;;
  *) echo "Cannot infer provider from model '$MODEL'" >&2; exit 1 ;;
esac
: "${!KEY_ENV:?Set $KEY_ENV in your host shell first}"

# 1) sec-bench instance image (cached after the first pull)
docker pull "hwiwonlee/secb.eval.x86_64.${INSTANCE_ID}"

# 2) build the DrillAgent layer on top
docker build \
  --build-arg INSTANCE_ID="${INSTANCE_ID}" \
  --build-arg PROJECT="${PROJECT}" \
  -t "${IMAGE}" \
  -f "${SCRIPT_DIR}/Dockerfile.drillagent" \
  "${SCRIPT_DIR}"

# 3) run the agent.
#    - Named container (no --rm) so it persists for inspection after it exits.
#      A prior container of the same name is cleared first so re-runs don't clash.
#    - output/ and workspace/ are bind-mounted separately so the host gets
#      results/output/<id>/ and results/workspace/<id>/ (DrillAgent namespaces
#      each by instance_id).
#    - The key is passed by reference (-e NAME, no value), so it never appears
#      in this host command line; the container's shell expands it.
mkdir -p "${HOST_RESULTS}/output" "${HOST_RESULTS}/workspace"
docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
docker run --name "${CONTAINER_NAME}" \
  -e "${KEY_ENV}" \
  -v "${HOST_RESULTS}/output:/src/drillagent/output" \
  -v "${HOST_RESULTS}/workspace:/src/drillagent/workspace" \
  "${IMAGE}" \
  bash -c "python3 src/drillagent/entries/single_secb_task.py \
    --instance-id ${INSTANCE_ID} \
    --repo-path /src/repos-llvm-cov \
    --basic-model ${MODEL} \
    --api-key \"\$${KEY_ENV}\" \
    $*"
