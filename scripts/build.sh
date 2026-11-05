#!/usr/bin/env bash
set -e
echo "====================================================================="
echo "  Compiling Pro-KODE Reference Implementation (C++20, -O3)"
echo "====================================================================="
mkdir -p bin
g++ -Wall -Wextra -O3 -std=c++20 src/pro_kode.cpp -o bin/pro_kode
echo "[SUCCESS] Binary compiled to bin/pro_kode"
