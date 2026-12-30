# Pro-KODE v2: Post-Quantum Keys on Demand with Active MPC

Clean, bug-free reference implementation, automated verification suite, analytical LWR parameter screening, interactive browser visualizer, and MP-SPDZ 0.4.4 specification scripts matching:

> **Pro-KODE: Post-Quantum Keys on Demand with Active MPC**
> Pierre-Alain Fouque, Matthieu Rambaud, and Rohitkumar R. Upadhyay

---

## Scope & Honesty Notice

- **Verified locally (Python 3.12, stdlib only):**
  - `src/ml_kem_768.py`: Full pure-Python **NIST FIPS 203 ML-KEM-768** (`KeyGen_internal`, `Encaps`, `Decaps`, implicit rejection, NTT, ByteEncode/Decode, exact 1184 B / 2400 B / 1088 B sizes).
  - `src/pro_kode_ref.py`: Single-process functional simulation of Pro-KODE over `p' = 2^255 - 19`, `M = 512`, `q_prf = 4096`, `B = 33`, `kappa = 194`, OS CSPRNG (`secrets`), injective length-prefixed domain tags, exact floor-rounding `TruncHiLo`, **leak-free `b XOR r` daBit conversion** (never opens `b - r`), seeded ML-KEM-768, direct ML-KEM-768, direct ML-DSA-65 (`T = 6097`, `Power2Round`), epoch handover with fresh MAC key `alpha`, and an offline-recipient envelope (HKDF-SHA256 + SHAKE256-CTR + HMAC-SHA256; use AES-256-GCM or ChaCha20-Poly1305 in production).
  - `src/verify_lwr_params.py`: Reproduces all closed-form bounds and Appendix D binary-LWR attack screens (including primal `(s, beta) = (8236, 8237)`).
  - `tests/test_pro_kode.py`: Full automated unit-test suite (positive, negative, algebraic, and transcript non-leakage tests).
- **Requires a Linux host with MP-SPDZ 0.4.4 (not executed on Windows):**
  - `mpc/seeded_mlkem768.mpc`, `mpc/direct_mlkem768.mpc`, `mpc/direct_mldsa65.mpc`, and `mpc/run_benchmarks.sh`. No runtime or bandwidth numbers are claimed by this repository until you run `run_benchmarks.sh` on a real Linux host and commit the resulting `logs/`.

---

## Quick Start (Python Reference & Tests)

No third-party packages are required (Python 3.10+ stdlib only):

```bash
# Run the full automated test suite
python -m unittest discover -s tests -v

# Verify all closed-form bounds and Appendix D LWR screens
python src/verify_lwr_params.py
```

Open `demo/index.html` in any modern browser for the interactive protocol visualizer.

---

## Running Real MP-SPDZ 0.4.4 Benchmarks (Linux)

```bash
export MPSPDZ_DIR=/path/to/MP-SPDZ-0.4.4
bash mpc/run_benchmarks.sh
```

This compiles `seeded_mlkem768.mpc` and `direct_mlkem768.mpc` over `p' = 2^255 - 19`, executes them under malicious Shamir (`n=3, t=1`), and saves raw logs under `logs/`.

---

## Key Fixes Over the Earlier Prototype (`pro-kode-code/`)

1. **Eliminated the `b - r` secret-bit leak** in `Bit2Field`: opens only `c = b + r - 2br = b XOR r`.
2. **Matched field and rounding specs:** `p' = 2^255 - 19`, `B = 33`, `kappa = 194`, and exact floor rounding (no `+ 2^10` nearest-rounding offset).
3. **Removed public secret-key reveal:** uses authorized private delivery (`reveal_to(0)` in MP-SPDZ).
4. **Replaced fixed-seed `std::mt19937_64` with OS CSPRNG (`secrets`)** and rotates `alpha` freshly across epoch handovers.
5. **Implemented full FIPS 203 ML-KEM-768** (rank 3, exact NTT, 1184/2400/1088 B encodings, implicit rejection) and direct ML-DSA-65 (`T = 6097`, `Power2Round_q(t, 13)`).

---

## License

MIT License. See [LICENSE](LICENSE).
