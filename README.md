# Pro-KODE: Actively Verifiable and Proactively Secure Post-Quantum Keys on Demand

[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://en.wikipedia.org/wiki/C%2B%2B20)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![NIST Standards](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204-green.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![PoPETS 2027](https://img.shields.io/badge/PoPETS-2027-purple.svg)](https://popets.org/)

This repository contains the complete reference implementation, MP-SPDZ verification programs, interactive demonstration suite, and reproducible benchmark harness for **Pro-KODE** (*Actively Verifiable and Proactively Secure Post-Quantum Keys on Demand*).

---

## 1. Overview & Theoretical Highlights

Pro-KODE is a post-quantum Distributed Key Management System (DKMS) that evaluates cryptographic secret keys on demand from a constant-size master secret key shared across a decentralized committee. Pro-KODE instantiates:
- **NIST ML-KEM (FIPS 203)**: Key Encapsulation Mechanism ($q = 3329, \eta = 2, k = 3$)
- **NIST ML-DSA (FIPS 204)**: Digital Signature Algorithm ($q = 8380417, \eta = 4, k = 6, \ell = 5$)

### Key Cryptographic Properties:
1. **Zero Zero-Knowledge Proofs (0 Bytes Overhead):** Eliminates all cryptographic zero-knowledge proofs (such as Bulletproofs or lattice-based $\Sigma$-proofs), reducing client bandwidth and computation by orders of magnitude.
2. **Exact First-Attempt Reconstruction ($\Delta = 0$):** Eliminates combinatorial candidate search ($\Delta \le 80$ in D-KODE, $3^{768} \approx 2^{1217}$ naive lattice search). The client recovers authentic private keys on the very first interpolation attempt.
3. **Strict 6-Round Online MPC Complexity:** Achieves the theoretical lower bound on round complexity: $5$ online rounds of parallel bit truncation ($\TruncHiLo$) plus $1$ online round of cross-modulus bit conversion ($\BitTwoField$). Public key derivation and noise sampling require exactly **0 online rounds**.
4. **Dual-Layer Native Verifiability:**
   - **Layer 1 (Inter-Server):** Information-theoretic SPDZ MACs over Mersenne 61-bit prime field $\mathbb{F}_{2^{61}-1}$ detect internal MPC tampering with probability $1 - 2^{-60}$.
   - **Layer 2 (Client-Side):** Post-quantum algebraic norm-check $\|\mathbf{t} - \mathbf{A}\mathbf{s} \pmod q\|_\infty \le \eta$ rejects poisoned secret key shares delivered by corrupted servers with probability $1 - 2^{-7198}$ (ML-KEM-768) without transferring proof bytes.
5. **Dynamic Committee Proactive Shamir Mechanism:** Single-round committee handovers ($\mathsf{PSS.Handover}$) with proactive secret refreshing, dynamic committee size transitions (e.g. $10 \to 12$ servers), and active cheat detection.

---

## 2. Repository Structure

```
pro-kode-code/
├── bin/                       # Pre-compiled executable binaries
│   └── pro_kode.exe           # Windows x64 binary (MinGW GCC 13.2, -O3)
├── demo/                      # Interactive Live Demonstration GUI
│   ├── index.html             # Standalone Live Web GUI (Open in any modern browser)
│   └── pro_kode_demo.html     # Mirrored demo file for local testing
├── mpc/                       # Formal Multi-Party Computation Program
│   └── pro_kode.mpc           # MP-SPDZ benchmark script (mal-shamir / spdz2k)
├── src/                       # Core C++20 Reference Implementation
│   └── pro_kode.cpp           # Self-contained reference implementation
├── scripts/                   # Automated build and execution scripts
│   ├── build.bat              # Windows compilation script
│   ├── run.bat                # Windows benchmark execution script
│   ├── build.sh               # Linux/macOS compilation script
│   └── run.sh                 # Linux/macOS benchmark execution script
├── CMakeLists.txt             # Cross-platform CMake build configuration
├── Makefile                   # GNU Makefile for POSIX environments
├── README.md                  # This documentation and verification guide
└── LICENSE                    # MIT Open Source License
```

---

## 3. Paper Mapping & Protocol Alignment

| Paper Algorithm / Section | Cryptographic Operation | Network Rounds | Implementation in `src/pro_kode.cpp` |
| :--- | :--- | :---: | :--- |
| **Section 4.1 & Alg 1** | Master Key Setup & DKG | **1 round** | `AuthenticEngine::run_1round_authenticated_dkg` |
| **Algorithm 1, Line 3** | Local Linear Projection | **0 rounds** | `MLKEM768Runner::project_identity` / `MLDSA65Runner` |
| **Algorithm 1, Line 4** | Parallel Bit Truncation | **5 rounds** | `AuthenticEngine::run_5round_trunc_hi_lo` |
| **Algorithm 1, Line 6** | daBit Cross-Modulus Conversion | **1 round** | `AuthenticEngine::bit2field_conversion` |
| **Section 4.1** | Centered Binomial Sampling ($\CBD_\eta$) | **0 rounds** | `sample_cbd_and_airdrop_public_key` |
| **Algorithm 2** | Partial Public Key Evaluation | **0 rounds** | `MLKEM768Runner::sample_cbd_and_airdrop_public_key` |
| **Algorithm 3** | Client Key Combination ($\Delta = 0$) | **1 round (DL)** | `MLKEM768Runner::client_reconstruct_and_verify` |
| **Algorithm 4** | Dynamic Committee Handover | **1 round** | `AuthenticEngine::run_dynamic_committee_handover` |
| **Layer 1 Defense** | Batched SPDZ IT-MAC Verification | **0 rounds** | `AuthenticEngine::verify_spdz_mac_batched` |
| **Layer 2 Defense** | Client Algebraic Norm-Check | **0 rounds** | `client_reconstruct_and_verify` ($\|\mathbf{t} - \mathbf{A}\mathbf{s}\|_\infty \le \eta$) |

---

## 4. Quickstart: Building & Running

### Prerequisites
- Any standard **C++20 compliant compiler**:
  - **Linux / macOS**: GCC 11+ or Clang 13+
  - **Windows**: MinGW-W64 GCC 11+ (e.g. Strawberry Perl / w64devkit) or MSVC 2019+
- **Zero external library dependencies**: Self-contained implementation includes native Keccak-f[1600] / SHAKE-256, Mersenne prime field arithmetic ($\mathbb{F}_{2^{61}-1}$), polynomial negacyclic ring arithmetic $\mathcal{R}_q = \mathbb{Z}_q[X]/(X^{256}+1)$, Beaver multiplication, parallel prefix trees, and daBit conversion.

### Option A: Windows (Batch Scripts / GCC)
```cmd
# Compile reference implementation:
scripts\build.bat

# Execute the complete benchmark suite:
scripts\run.bat
```

### Option B: Linux / macOS (Makefile / Bash)
```bash
# Build using GNU Make:
make

# Run benchmark test suite:
make test
```

### Option C: CMake (Cross-Platform)
```bash
mkdir build && cd build
cmake ..
cmake --build . --config Release
./bin/pro_kode
```

---

## 5. Live Interactive Demonstration (`demo/index.html`)

An interactive, zero-dependency browser demonstration is provided in `demo/index.html`. It simulates the entire Pro-KODE protocol directly in the browser using client-side JavaScript:
- **Interactive Committee Selection**: Choose any qualified quorum ($t \ge 5$ of $10$ servers).
- **On-Demand Key Derivation**: Step-by-step 6-round derivation visualization.
- **Byzantine Cheater Injection**:
  - *Attack 1 (Wire Tampering)*: Injects additive error into MPC intermediate wires $\to$ caught by Layer 1 SPDZ IT-MAC check.
  - *Attack 2 (Key Poisoning)*: Injects offset $+500$ into reconstructed secret key $\to$ caught by Layer 2 algebraic norm-check ($\|\mathbf{t} - \mathbf{A}\mathbf{s}\|_\infty \le \eta$).
- **Post-Quantum Stealth Address Messaging**: Alice encapsulates an ephemeral shared secret to Bob's one-time stealth identity using ML-KEM.Encaps; Bob decapsulates and decrypts received messages.

**To run the demo:**
Simply double-click `demo/index.html` in Windows Explorer or open it in any web browser (Chrome, Edge, Safari, Firefox). No web server, Node.js, or build step is required.

---

## 6. Experimental Performance & Reproduction (Paper Tables 2 & 3)

Executing `pro_kode.exe` reproduces the experimental findings reported in the paper:

```text
===============================================================================
   Pro-KODE: Actively Verifiable & Proactively Secure Post-Quantum Keys on Demand
   End-to-End Implementation: 1-Round Authenticated DKG & Dynamic PSS Handover
===============================================================================

>>> PART A: 1-Round Authenticated DKG Benchmark (N = 10, t = 3)
  [DKG] Computation Time: 2368 us (236 us / server)
  [DKG] Network Rounds:   1 round (Masked input broadcast)
  [DKG] Bandwidth:        360 KB total (36 KB / server)
  [DKG] Server Storage:   8 KB (Constant O(1) Master Key + MAC)

>>> PART B: Dynamic Committee Handover (Algorithm 4: 10-party -> 12-party)
  [Handover] Computation Time: 6027 us (Lagrange assembly at new committee)
  [Handover] Network Rounds:   1 round (Sub-share distribution)
  [Handover] Bandwidth:        960 KB (80 KB / new server)
  [Handover] Honest Committee IT-MAC Verification:  PASSED (AUTHENTIC)
  [Handover] Active Corrupted Sub-Share Detection: DETECTED & ABORTED (SECURE)

>>> PART C: NIST ML-KEM-768 Full Derivation Benchmark (k=3, eta=2, q=3329)
  [ML-KEM-768] Local Projection (0 rounds):     207562 us
  [ML-KEM-768] 6-Round Online MPC Execution:     227698 us (227 ms)
  [ML-KEM-768] Online Rounds (5 Trunc + 1 daBit): 6 rounds
  [ML-KEM-768] MPC Bandwidth:                   190560 KB (19056 KB / server)
  [ML-KEM-768] Layer 1 Inter-Server MAC Check:  PASSED
  [ML-KEM-768] Local CBD & Public Key Airdrop:   6138 us (0 server rounds)
  [ML-KEM-768] Client Dynamic Extraction (Delta=0): 697 us (Zero Trial Search!)
  [ML-KEM-768] Layer 2 Client Norm-Check:        AUTHENTIC (eta <= 2)
  [ML-KEM-768] Zero-Knowledge Proof Overhead:    EXACTLY 0 BYTES

>>> PART D: NIST ML-DSA-65 Full Derivation Benchmark (k=6, l=5, eta=4, q=8380417)
  [ML-DSA-65] Local Projection (0 rounds):      1631777 us
  [ML-DSA-65] 6-Round Online MPC Execution:      1997281 us (1997 ms)
  [ML-DSA-65] Online Rounds (5 Trunc + 1 daBit): 6 rounds
  [ML-DSA-65] MPC Bandwidth:                    1397440 KB (139744 KB / server)
  [ML-DSA-65] Layer 1 Inter-Server MAC Check:   PASSED
  [ML-DSA-65] Local CBD & Public Key Airdrop:    27793 us (0 server rounds)
  [ML-DSA-65] Client Dynamic Extraction (Delta=0): 2960 us (Zero Trial Search!)
  [ML-DSA-65] Layer 2 Client Norm-Check:         AUTHENTIC (eta <= 4)
  [ML-DSA-65] Zero-Knowledge Proof Overhead:     EXACTLY 0 BYTES

===============================================================================
  PERFORMANCE COMPARISON: Pro-KODE vs RELATED PROTOCOLS                        
===============================================================================
Scheme                Rounds      Comp (LAN)      Comp (WAN)      ZK Proofs       Delta Search
-------------------------------------------------------------------------------
D-KODE (CCS '22)      O(1) [RSS]  ~180 ms         ~220 ms         571-bit EC      Delta <= 80
LaKey (USENIX '24)    8 rounds    12.9 ms         173 ms          None            N/A (Scalar)
Great-LaKey (25)      5 rounds    10.8 ms         111 ms          1185 B (ZK)     N/A (Scalar)
Pro-KODE (ML-KEM)     6 rounds    1789 ms         15958 ms        0 Bytes         Delta = 0
Pro-KODE (ML-DSA)     6 rounds    13446 ms        116595 ms       0 Bytes         Delta = 0
-------------------------------------------------------------------------------
  ALL PRO-KODE PROTOCOL VERIFICATIONS AND ACTIVE CHEATER TESTS PASSED!         
===============================================================================
```

---

## 7. Formal MP-SPDZ Replication

For formal multi-party verification under malicious threshold dishonest-majority models, the repository provides `mpc/pro_kode.mpc`.

To compile and execute with [MP-SPDZ](https://github.com/data61/MP-SPDZ):
```bash
# 1. Copy script into MP-SPDZ Programs directory:
cp mpc/pro_kode.mpc /path/to/MP-SPDZ/Programs/Source/

# 2. Compile for 64-bit prime field:
cd /path/to/MP-SPDZ
./compile.py pro_kode

# 3. Run under malicious Shamir or SPDZ2k engine across 3 to 10 parties:
./Scripts/mal-shamir.sh pro_kode
```

---

## 8. Citation

If you use Pro-KODE in your research or systems, please cite the paper:

```bibtex
@inproceedings{ProKODE27,
  title     = {{Pro-KODE}: Actively Verifiable and Proactively Secure Post-Quantum Keys on Demand},
  author    = {Anonymous Authors},
  booktitle = {Proceedings on Privacy Enhancing Technologies (PoPETS 2027)},
  volume    = {2027},
  number    = {3},
  pages     = {1--14},
  year      = {2027}
}
```

---

## 9. License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
