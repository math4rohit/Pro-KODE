#!/usr/bin/env bash
set -e
if [ ! -f "bin/pro_kode" ]; then
    echo "[INFO] Binary not found. Building first..."
    bash scripts/build.sh
fi
echo "====================================================================="
echo "  Executing Pro-KODE Benchmark Suite"
echo "====================================================================="
./bin/pro_kode
