#!/usr/bin/env bash
# Honest Linux runner for MP-SPDZ 0.4.4 compilation and execution.
# Usage:
#   export MPSPDZ_DIR=/path/to/MP-SPDZ-0.4.4
#   bash mpc/run_benchmarks.sh
set -euo pipefail

MPSPDZ_DIR="${MPSPDZ_DIR:?Set MPSPDZ_DIR to your MP-SPDZ 0.4.4 directory}"
PRIME="57896044618658097711785492504343953926634992332820282019728792003956564819949" # 2^255 - 19
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="${SCRIPT_DIR}/../logs"
mkdir -p "${LOG_DIR}"

for prog in seeded_mlkem768 direct_mlkem768; do
  cp "${SCRIPT_DIR}/${prog}.mpc" "${MPSPDZ_DIR}/Programs/Source/"
  echo "=== Compiling ${prog} over p' = 2^255 - 19 ==="
  (cd "${MPSPDZ_DIR}" && ./compile.py -P "${PRIME}" "${prog}") | tee "${LOG_DIR}/${prog}_compile.log"
  echo "=== Running ${prog} (malicious Shamir, n=3, t=1, encrypted loopback) ==="
  (cd "${MPSPDZ_DIR}" && ./Scripts/mal-shamir.sh "${prog}" -N 3 -T 1) | tee "${LOG_DIR}/${prog}_run.log"
done

echo "Raw logs saved under ${LOG_DIR}/"
