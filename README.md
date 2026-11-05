# Pro-KODE: Reference Implementation and Artifact Evaluation

This repository provides the reference implementation, reproducible benchmark harness, and interactive demonstration for:
> **Pro-KODE: Actively Verifiable and Proactively Secure Post-Quantum Keys on Demand**

---

## 1. Repository Structure

```
pro-kode-code/
├── src/
│   └── pro_kode.cpp     # Complete C++20 reference implementation (NIST ML-KEM-768, ML-DSA-65)
├── demo/
│   └── index.html       # Standalone interactive web GUI (Open in any modern browser)
├── mpc/
│   └── pro_kode.mpc     # MP-SPDZ script for formal MPC protocol evaluation
├── scripts/
│   ├── build.sh / .bat  # Compilation scripts (Linux / Windows)
│   └── run.sh / .bat    # Benchmark execution scripts (Linux / Windows)
├── Makefile             # GNU Makefile for POSIX systems
├── CMakeLists.txt       # CMake build configuration
├── LICENSE              # MIT License
└── README.md            # Artifact documentation
```

---

## 2. Requirements

- **C++ Compiler**: Any standard C++20 compiler:
  - GCC 11+
  - Clang 13+
  - MSVC 2019+
- **Zero External C++ Dependencies**: The implementation is completely self-contained (includes native Keccak-f[1600] / SHAKE-256, Mersenne prime field arithmetic $\mathbb{F}_{2^{61}-1}$, and polynomial ring arithmetic).
- Optional: Web browser (Chrome, Firefox, Safari, Edge) to run `demo/index.html`.
- Optional: [MP-SPDZ](https://github.com/data61/MP-SPDZ) to run the formal MPC program.

---

## 3. Build & Run Instructions

### Option A: Linux / macOS (Makefile)
```bash
# Build the binary
make

# Run the benchmark suite
./bin/pro_kode
```

### Option B: Windows (Batch Scripts)
```cmd
# Build the binary
scripts\build.bat

# Run the benchmark suite
scripts\run.bat
```

### Option C: CMake (Cross-Platform)
```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
./bin/pro_kode
```

---

## 4. Benchmark Verification

Running `./bin/pro_kode` executes the four evaluation phases reported in the paper:
1. **Authenticated 1-Round DKG**: Distributed setup of master secret key with SPDZ IT-MACs.
2. **Dynamic Committee Handover**: Proactive secret sharing refresh and committee reconfiguration ($10 \to 12$ servers) with cheat detection.
3. **NIST ML-KEM-768 Key Derivation**: 6-round online MPC execution, zero-round CBD sampling, deterministic $\Delta = 0$ client reconstruction, and client algebraic norm-check.
4. **NIST ML-DSA-65 Key Derivation**: Full derivation for lattice signature keys.

---

## 5. Interactive Browser Demonstration

Open `demo/index.html` in any web browser. 

The standalone GUI demonstrates:
- Decentralized committee key generation from a $(t, n)$ threshold committee.
- Step-by-step 6-round online MPC derivation protocol.
- Active Byzantine cheat detection:
  - **Inter-Server MAC failure**: Injects wire tampering into MPC intermediate states.
  - **Client Algebraic Norm-Check failure**: Injects key poisoning into reconstructed shares.
- Post-quantum stealth address messaging with ephemeral ML-KEM encapsulation/decapsulation.

---

## 6. Formal MP-SPDZ Evaluation

To execute the protocol inside MP-SPDZ under malicious threshold models:
```bash
# 1. Copy script into MP-SPDZ
cp mpc/pro_kode.mpc /path/to/MP-SPDZ/Programs/Source/

# 2. Compile for 64-bit prime field
cd /path/to/MP-SPDZ
./compile.py pro_kode

# 3. Run under malicious Shamir engine
./Scripts/mal-shamir.sh pro_kode
```

---

## 7. License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
