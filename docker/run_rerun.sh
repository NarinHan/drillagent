#!/usr/bin/env bash
#
# run_rerun.sh - re-run the instances whose original result was contaminated by
# reading the committed prior-run logs (logs/run-sonnet-*.log, run-ablation-*).
# Those logs are now git-removed (commit 1d408b5), so this is a clean re-run.
#
# Scope: the 7 crash-producing instances that read a prior-run log
#   EXACT   : gpac.cve-2023-41000, imagemagick.cve-2019-17541,
#             exiv2.cve-2017-17669, exiv2.cve-2018-17229, mruby.cve-2018-12248
#   variant : libredwg.cve-2020-21827, libredwg.cve-2021-28237
#
# Usage (identical semantics to run_batch.sh):
#   OPENAI_API_KEY=... ./docker/run_rerun.sh          # all groups in parallel
#   OPENAI_API_KEY=... ./docker/run_rerun.sh <1-4>    # one group only (streams logs live)
#
# PREREQ: push commit 1d408b5 (logs removal) to the fork, git pull on the build
# host, then `docker builder prune -f` so the clone layer picks up the new code
# WITHOUT the logs/ directory. Verify in a container: `ls /src/drillagent/logs`
# should be empty (recreated at runtime) and contain no run-sonnet*/run-ablation*.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODEL="gpt-6-luna"
EFFORT="none"
MAX_INNER="10"
NGROUPS=4

: "${OPENAI_API_KEY:?Set OPENAI_API_KEY in your shell first}"

declare -A BUDGET=(
  [exiv2]=2.8  [gpac]=4.0  [imagemagick]=3.7  [libredwg]=2.6  [mruby]=3.9
)

INSTANCES=(
  gpac.cve-2023-41000
  imagemagick.cve-2019-17541
  exiv2.cve-2017-17669
  exiv2.cve-2018-17229
  mruby.cve-2018-12248
  libredwg.cve-2020-21827
  libredwg.cve-2021-28237
)

BATCH_LOG_DIR="${BATCH_LOG_DIR:-$PWD/batch-logs-rerun}"
mkdir -p "${BATCH_LOG_DIR}"

run_one() {
  local inst="$1"
  local proj="${inst%%.*}"
  local budget="${BUDGET[$proj]:-}"
  if [[ -z "$budget" ]]; then
    echo "[$(date '+%F %T')] SKIP $inst - no budget configured for project '$proj'"
    return 0
  fi
  local log="${BATCH_LOG_DIR}/${inst}.log" rc
  echo "[$(date '+%F %T')] START $inst (project=$proj budget=\$$budget)"
  if [[ "${STREAM:-0}" == "1" ]]; then
    KEEP_ALIVE=0 "${SCRIPT_DIR}/run_instance.sh" "$inst" "$MODEL" "$EFFORT" \
        --max-budget "$budget" --max-inner-iterations "$MAX_INNER" --force-clear-cache 2>&1 | tee "$log"
    rc=${PIPESTATUS[0]}
  else
    KEEP_ALIVE=0 "${SCRIPT_DIR}/run_instance.sh" "$inst" "$MODEL" "$EFFORT" \
        --max-budget "$budget" --max-inner-iterations "$MAX_INNER" --force-clear-cache \
        >"$log" 2>&1
    rc=$?
  fi
  echo "[$(date '+%F %T')] END   $inst (exit $rc)"
}

run_group() {
  local g="$1" i=0
  for inst in "${INSTANCES[@]}"; do
    if (( i % NGROUPS == g )); then run_one "$inst"; fi
    i=$((i+1))
  done
  echo "[$(date '+%F %T')] group $((g+1)) done"
}

if [[ $# -ge 1 ]]; then
  g=$(( ${1} - 1 ))
  if (( g < 0 || g >= NGROUPS )); then echo "group must be 1..${NGROUPS}" >&2; exit 1; fi
  : "${STREAM:=1}"
  echo "Running group $((g+1))/${NGROUPS} only (sequential); streaming logs (also saved under ${BATCH_LOG_DIR}/)."
  run_group "$g"
else
  : "${STREAM:=0}"
  echo "Launching ${NGROUPS} groups in parallel over ${#INSTANCES[@]} instances..."
  pids=()
  for g in $(seq 0 $((NGROUPS-1))); do
    run_group "$g" > "${BATCH_LOG_DIR}/group-$((g+1)).log" 2>&1 &
    pids+=("$!")
    echo "  group $((g+1)) -> PID $! (log: ${BATCH_LOG_DIR}/group-$((g+1)).log)"
  done
  echo "Watch with: tail -f ${BATCH_LOG_DIR}/group-*.log"
  rc=0
  for p in "${pids[@]}"; do wait "$p" || rc=1; done
  echo "All groups complete (aggregate exit ${rc})."
fi
