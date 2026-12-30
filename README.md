# Pro-KODE: Post-Quantum Keys on Demand with Active MPC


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

## License

MIT License. See [LICENSE](LICENSE).
