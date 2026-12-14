#!/usr/bin/env bash
#
# run_batch.sh - run DrillAgent over many instances, split into 5 groups.
#   * Within a group, instances run SEQUENTIALLY.
#   * The 5 groups run CONCURRENTLY (so up to 5 instances at once).
#   * Budget is per-project (table below); model gpt-6-luna, effort none,
#     --max-inner-iterations 10.
#
# Usage:
#   OPENAI_API_KEY=... ./docker/run_batch.sh           # launch all 5 groups in parallel
#   OPENAI_API_KEY=... ./docker/run_batch.sh <1-5>     # run ONE group only (for manual tmux parallelism)
#
# For long runs, launch under tmux or nohup so an SSH drop doesn't kill it, e.g.:
#   nohup env OPENAI_API_KEY=$OPENAI_API_KEY ./docker/run_batch.sh >batch-logs/batch.out 2>&1 &
#
# Requires bash 4+ (associative arrays). Needs the latest run_instance.sh
# (KEEP_ALIVE support). Before launching, make sure the clone-layer cache is
# fresh: docker builder prune -f  (so every image picks up the latest fork code).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODEL="gpt-6-luna"
EFFORT="none"
MAX_INNER="10"
NGROUPS=5

: "${OPENAI_API_KEY:?Set OPENAI_API_KEY in your shell first}"

# Per-project dollar budget.
declare -A BUDGET=(
  [exiv2]=2.8  [faad2]=3.4  [gpac]=4.0  [imagemagick]=3.7  [libiec61850]=2.8
  [libjpeg-turbo]=1.7  [libmodbus]=2.8  [libplist]=2.8  [libredwg]=2.6  [libxls]=2.8
  [matio]=2.3  [mruby]=3.9  [njs]=3.4  [openexr]=2.8  [openjpeg]=3.1  [qpdf]=2.9
  [upx]=2.8  [yara]=1.8
)

INSTANCES=(
  exiv2.cve-2017-14864
  exiv2.cve-2017-17669
  exiv2.cve-2018-17229
  faad2.cve-2018-20197
  faad2.cve-2018-20198
  faad2.cve-2018-20359
  imagemagick.cve-2017-11540
  imagemagick.cve-2017-18022
  imagemagick.cve-2019-13299
  imagemagick.cve-2019-13309
  imagemagick.cve-2019-13310
  imagemagick.cve-2019-13311
  imagemagick.cve-2019-17541
  imagemagick.cve-2021-3962
  libiec61850.cve-2021-45769
  libiec61850.cve-2023-27772
  libjpeg-turbo.cve-2020-13790
  libmodbus.cve-2022-0367
  libplist.cve-2017-5545
  libredwg.cve-2020-21814
  libredwg.cve-2020-21816
  libredwg.cve-2020-21827
  libredwg.cve-2020-21834
  libredwg.cve-2021-28236
  libredwg.cve-2021-28237
  libredwg.cve-2021-42586
  libxls.cve-2023-38855
  matio.cve-2019-20017
  mruby.cve-2018-11743
  mruby.cve-2018-12248
  mruby.cve-2018-12249
  mruby.cve-2022-0614
  mruby.cve-2022-0717
  mruby.cve-2022-1212
  mruby.cve-2022-1276
  mruby.cve-2022-1427
  njs.cve-2019-13617
  njs.cve-2022-29779
  njs.cve-2022-31306
  njs.cve-2023-27730
  openexr.cve-2020-16587
  openjpeg.cve-2024-56827
  qpdf.cve-2021-36978
  upx.cve-2023-23457
  yara.cve-2016-10211
  yara.cve-2017-5924
)

BATCH_LOG_DIR="${BATCH_LOG_DIR:-$PWD/batch-logs}"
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
    # single-group mode: stream to the terminal AND save to the per-instance log
    KEEP_ALIVE=0 "${SCRIPT_DIR}/run_instance.sh" "$inst" "$MODEL" "$EFFORT" \
        --max-budget "$budget" --max-inner-iterations "$MAX_INNER" 2>&1 | tee "$log"
    rc=${PIPESTATUS[0]}
  else
    KEEP_ALIVE=0 "${SCRIPT_DIR}/run_instance.sh" "$inst" "$MODEL" "$EFFORT" \
        --max-budget "$budget" --max-inner-iterations "$MAX_INNER" \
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
  : "${STREAM:=1}"   # single group: show run_instance.sh logs live (STREAM=0 to silence)
  echo "Running group $((g+1))/${NGROUPS} only (sequential); streaming logs (also saved under ${BATCH_LOG_DIR}/)."
  run_group "$g"
else
: "${STREAM:=0}"   # parallel: per-instance detail goes to batch-logs/<instance>.log (5 streams can't interleave)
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
