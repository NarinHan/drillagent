#!/usr/bin/env bash
#
# run_instance.sh - build a per-instance DrillAgent image on top of the
# sec-bench eval image and run the agent inside it.
#
# Usage:
#   OPENAI_API_KEY=... ./docker/run_instance.sh <instance_id> <model> [reasoning_effort] [extra drillagent args...]
#
#   <reasoning_effort> is optional and positional (like <model>): one of
#   minimal|low|medium|high. If omitted it defaults to 'medium'. Anything that
#   isn't one of those four is treated as an extra drillagent arg.
#
# Examples:
#   ./docker/run_instance.sh mruby.cve-2022-1276 gpt-6-luna high
#   ./docker/run_instance.sh mruby.cve-2022-1276 gpt-6-luna high --force-clear-cache
#   ./docker/run_instance.sh mruby.cve-2022-1276 gpt-6-luna --disable-path-exploration   # effort=medium
#
# Container name:  da-<instance_id with dots -> dashes>  (kept alive after the job).
# Host outputs:    ./results/output/<instance_id>/  and  ./results/workspace/<instance_id>/
set -euo pipefail

INSTANCE_ID="${1:?usage: run_instance.sh <instance_id> <model> [reasoning_effort] [extra args]}"
MODEL="${2:?usage: run_instance.sh <instance_id> <model> [reasoning_effort] [extra args]}"

# Third positional is reasoning effort IF it is one of the known values;
# otherwise default to medium and leave it in the pass-through args.
EFFORT="medium"
if [[ "${3:-}" =~ ^(minimal|low|medium|high)$ ]]; then
  EFFORT="$3"; shift 3
else
  shift 2
fi
EXTRA=("$@")

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="${INSTANCE_ID%%.*}"
IMAGE="drillagent/${INSTANCE_ID}"
CONTAINER_NAME="da-${INSTANCE_ID//./-}"
HOST_RESULTS="${HOST_RESULTS:-$PWD/results}"

case "$MODEL" in
  *gpt*|*o1*|*o3*|*o4*)     KEY_ENV=OPENAI_API_KEY ;;
  *claude*|*sonnet*|*opus*) KEY_ENV=ANTHROPIC_API_KEY ;;
  *gemini*)                 KEY_ENV=GEMINI_API_KEY ;;
  *) echo "Cannot infer provider from model '$MODEL'" >&2; exit 1 ;;
esac
: "${!KEY_ENV:?Set $KEY_ENV in your host shell first}"

docker pull "hwiwonlee/secb.eval.x86_64.${INSTANCE_ID}"

docker build \
  --build-arg INSTANCE_ID="${INSTANCE_ID}" \
  --build-arg PROJECT="${PROJECT}" \
  -t "${IMAGE}" \
  -f "${SCRIPT_DIR}/Dockerfile.drillagent" \
  "${SCRIPT_DIR}"

mkdir -p "${HOST_RESULTS}/output" "${HOST_RESULTS}/workspace"
docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true

# Build the pass-through drillagent arg string, quoted safely.
printf -v EXTRA_STR '%q ' "${EXTRA[@]+"${EXTRA[@]}"}"

# Run the agent, then keep the container alive (tail -f) so it does NOT exit when
# the job finishes -- `docker exec -it <name> bash` to inspect, `docker stop/rm`
# when done. The key is passed by reference (-e), never on this command line.
docker run --name "${CONTAINER_NAME}" \
  -e "${KEY_ENV}" \
  -v "${HOST_RESULTS}/output:/src/drillagent/output" \
  -v "${HOST_RESULTS}/workspace:/src/drillagent/workspace" \
  "${IMAGE}" \
  bash -c "python3 src/drillagent/entries/single_secb_task.py \
    --instance-id ${INSTANCE_ID} \
    --repo-path /src/repos-llvm-cov \
    --basic-model ${MODEL} \
    --reasoning-effort ${EFFORT} \
    --api-key \"\$${KEY_ENV}\" \
    ${EXTRA_STR}; \
    ec=\$?; echo \"=== job finished (exit \$ec); container kept alive. exec in another terminal; docker stop/rm ${CONTAINER_NAME} when done ===\"; \
    tail -f /dev/null"
