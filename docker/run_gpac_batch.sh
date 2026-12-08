#!/usr/bin/env bash
#
# run_gpac_batch.sh - run DrillAgent over the selected gpac instances, one at a time.
#
# Usage:
#   OPENAI_API_KEY=... ./docker/run_gpac_batch.sh
#
# Per-instance settings (edit the variables below to change):
#   model = gpt-6-luna, reasoning-effort = none,
#   --max-budget 4.0, --max-inner-iterations 10
#
# Each instance builds its image, runs DrillAgent until it hits the dollar budget
# (or the outer safety ceiling), then the next starts. Containers run with
# KEEP_ALIVE=0 (run once, then stop) so the loop can proceed; they are left
# STOPPED (not removed) for inspection. Results land under ./results/, and a
# per-instance console log under ./batch-logs/.
set -uo pipefail   # intentionally NOT -e: one failing instance must not abort the batch

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

MODEL="gpt-6-luna"
EFFORT="none"
MAX_BUDGET="4.0"
MAX_INNER="10"

: "${OPENAI_API_KEY:?Set OPENAI_API_KEY in your shell first}"

INSTANCES=(
  gpac.cve-2021-32437
  gpac.cve-2021-32438
  gpac.cve-2021-32439
  gpac.cve-2022-1795
  gpac.cve-2023-0760
  gpac.cve-2023-0819
  gpac.cve-2023-41000
  gpac.cve-2023-4681
  gpac.cve-2023-4682
  gpac.cve-2023-46928
  gpac.cve-2023-46930
  gpac.cve-2023-4758
  gpac.cve-2023-48011
  gpac.cve-2023-5998
)

BATCH_LOG_DIR="${BATCH_LOG_DIR:-$PWD/batch-logs}"
mkdir -p "${BATCH_LOG_DIR}"

total=${#INSTANCES[@]}
n=0
declare -a RESULTS=()

echo "=== gpac batch: ${total} instances | model=${MODEL} effort=${EFFORT} budget=\$${MAX_BUDGET} inner=${MAX_INNER} ==="
start_all=$(date +%s)

for inst in "${INSTANCES[@]}"; do
  n=$((n+1))
  echo ""
  echo "########################################################"
  echo "# [$(date '+%F %T')] (${n}/${total}) ${inst}"
  echo "########################################################"
  t0=$(date +%s)
  KEEP_ALIVE=0 "${SCRIPT_DIR}/run_instance.sh" "${inst}" "${MODEL}" "${EFFORT}" \
      --max-budget "${MAX_BUDGET}" --max-inner-iterations "${MAX_INNER}" \
      2>&1 | tee "${BATCH_LOG_DIR}/${inst}.log"
  rc=${PIPESTATUS[0]}
  dt=$(( $(date +%s) - t0 ))
  echo "# [$(date '+%F %T')] (${n}/${total}) ${inst} done in ${dt}s (exit ${rc})"
  RESULTS+=("${inst}  exit=${rc}  ${dt}s")
done

echo ""
echo "=== batch complete in $(( $(date +%s) - start_all ))s ==="
printf '%s\n' "${RESULTS[@]}"
echo ""
echo "Exit code meaning (from single_secb_task.py): 0 = PoV(s) generated;"
echo "  1 = completed, no PoV / incomplete; 130 = interrupted; other = fatal error."
echo "Console logs: ${BATCH_LOG_DIR}/<instance>.log"
echo "Outputs:      ${HOST_RESULTS:-$PWD/results}/output/<instance>/"
echo "Stopped containers kept for inspection; remove with: docker container prune"
