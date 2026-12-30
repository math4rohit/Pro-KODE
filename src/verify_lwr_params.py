"""Verify analytical parameter bounds in Pro-KODE (Sections 2-6, Appendices C-D).

No MPC or network benchmarks are run by this script; it checks only the
closed-form mathematical bounds and lattice-screening formulas reported in
the manuscript.
"""

from __future__ import annotations

import math


def check_core_parameters() -> None:
    M = 512
    q_prf = 4096
    D = q_prf // 2
    p_prime = (1 << 255) - 19
    B = 33
    lam = 128
    Q = 1 << 64
    kappa = lam + math.ceil(math.log2(Q)) + 2

    max_ip = M * (q_prf - 1) ** 2
    headroom_lhs = (1 << (B + kappa)) + (1 << B)
    assert max_ip < (1 << B)
    assert headroom_lhs < p_prime

    tagged_bytes = 2 * M * math.ceil(math.log2(p_prime) / 8)
    print(f"max_ip={max_ip} (< 2^{B}={1<<B}), {max_ip/1e9:.4f}e9")
    print(f"3^768 = 2^{768 * math.log2(3):.2f}")
    print(f"kappa={kappa}, headroom ok={headroom_lhs < p_prime}")
    print(f"tagged master payload={tagged_bytes} bytes ({tagged_bytes/1024:.1f} KiB)")

    # ML-KEM-768 direct bit count
    k_kem, eta1 = 3, 2
    direct_kem_bits = 256 * 4 * k_kem * eta1 + 256
    print(f"ML-KEM-768 direct bits={direct_kem_bits}, seeded bits=512")

    # Master-key budgets
    J = 1 << 16
    Q_H = 1 << 24
    m_seed = Q_H + 512 * J
    m_dir = Q_H + 6400 * J
    N_seed = D * (m_seed + (1 << 19))
    N_dir = D * (m_dir + (1 << 19))
    print(f"m_seed={m_seed:,}, D*m_seed={D*m_seed:,}, N_seed={N_seed:,}")
    print(f"m_dir={m_dir:,}, N_dir={N_dir:,}")

    # Chernoff filter shortage bounds
    def chernoff_log2(N: int, m: int, d_div: int) -> float:
        mu = N / d_div
        diff = mu - m
        return -(diff * diff) / (2 * mu) / math.log(2)

    print(f"Direct 6400 filter (N=15,564,800): log2 delta <= {chernoff_log2(15_564_800, 6400, D):.2f}")
    print(f"Seeded budget filter (N=N_seed):   log2 delta <= {chernoff_log2(N_seed, m_seed, D):.2f}")
    print(f"Direct budget filter (N=N_dir):    log2 delta <= {chernoff_log2(N_dir, m_dir, D):.2f}")


def check_mldsa65_rejection() -> None:
    N = 256 * (5 + 6)  # 2816
    eta = 4
    m = 2 * eta + 1  # 9
    b = math.ceil(math.log2(m))  # 4
    p = m / (1 << b)  # 9/16

    def log2_binom_lt(T: int, k_max: int, prob: float) -> float:
        # Log-sum-exp for exact binomial CDF Pr[Bin(T, prob) < k_max]
        lterms = [
            math.lgamma(T + 1) - math.lgamma(k + 1) - math.lgamma(T - k + 1)
            + k * math.log(prob) + (T - k) * math.log(1 - prob)
            for k in range(k_max)
        ]
        mx = max(lterms)
        return (mx + math.log(sum(math.exp(x - mx) for x in lterms))) / math.log(2)

    for T in (6097, 6379):
        print(f"ML-DSA-65 T={T}, L={b*T}: exact log2 Pr[Bin<{N}] = {log2_binom_lt(T, N, p):.2f}")


def check_appendix_d() -> None:
    M = 512
    q = 4096
    D = q // 2
    sigma = math.sqrt((D * D + 2) / 12)
    tau = 591.0
    print(f"Primal RMS sigma={sigma:.2f}")

    # Standard BKZ root Hermite factor delta_beta (Chen 2013 asymptotic formula)
    def delta_beta(beta: int) -> float:
        return (((math.pi * beta) ** (1.0 / beta)) * beta / (2 * math.pi * math.e)) ** (1.0 / (2 * (beta - 1)))

    def primal_passes(s: int, beta: int) -> bool:
        d = s + 1
        if beta > d or beta < 40:
            return False
        lhs = math.log(sigma) + 0.5 * math.log(beta)
        rhs = (2 * beta - d - 1) * math.log(delta_beta(beta)) + (math.log(tau) + (s - M) * math.log(q)) / d
        return lhs <= rhs

    # Quick check for s <= 6400
    found_6400 = None
    for s in range(M + 1, 6401):
        for beta in range(40, s + 2, 10):
            if primal_passes(s, beta):
                found_6400 = (s, beta)
                break
        if found_6400:
            break
    print(f"Primal screen s<=6400 (step 10): {found_6400}")

    # Check neighborhood around paper's (8236, 8237)
    for s in range(8233, 8240):
        hits = [beta for beta in range(max(40, s - 5), s + 2) if primal_passes(s, beta)]
        if hits:
            print(f"Primal pass s={s}: beta={hits}")

    # Balanced signed dual relations (t=1 and t=q-1 both contribute)
    def dual_log2(s: int, w: int) -> tuple[float, float]:
        log2_cnt = (
            math.lgamma(s + 1) - math.lgamma(w + 1) - math.lgamma(s - w + 1)
            + math.lgamma(w + 1) - 2 * math.lgamma(w // 2 + 1)
        ) / math.log(2) - 1 - M * 12
        # Leading odd terms t=1 and t=q-1 (identical sine magnitude)
        t_sum = 0.0
        for t in range(1, q, 2):
            val = (D * abs(math.sin(math.pi * t / q))) ** (-w)
            t_sum += val
            if val == 0.0:
                continue
        log2_bias = math.log2(2.0) - w * math.log2(D * math.sin(math.pi / q))
        return log2_cnt, log2_bias

    for label, s, w in (("6400", 6400, 1368), ("6400-2", 6400, 1366), ("m_dir", 436_207_616, 268), ("m_dir-2", 436_207_616, 266)):
        cnt, bias = dual_log2(s, w)
        print(f"Dual {label} (s={s:,}, w={w}): log2 E[cnt]={cnt:.2f}, log2 bias={bias:.2f}")

    # Odd coordinates & quadratic lift
    prob_odd = sum(math.comb(M, k) for k in range(256, M + 1)) / (2 ** M)
    quad_cols = 2 * M + math.comb(M, 2)
    print(f"P(odd>=256)={prob_odd:.4f}, quad_lift_cols={quad_cols}")

    # ANF monomial lower bound: coeff of X^2048 in prod_{l=0}^3 (1+X^(2^l))^256
    dp = [0] * 2049
    dp[0] = 1
    for l in range(4):
        step = 1 << l
        poly = [math.comb(256, j) for j in range(2048 // step + 1)]
        ndp = [0] * 2049
        for a in range(2049):
            if dp[a] == 0:
                continue
            for j, cj in enumerate(poly):
                idx = a + j * step
                if idx > 2048:
                    break
                ndp[idx] += dp[a] * cj
        dp = ndp
    print(f"ANF coeff X^2048 = 2^{math.log2(dp[2048]):.2f}")


if __name__ == "__main__":
    check_core_parameters()
    check_mldsa65_rejection()
    check_appendix_d()
