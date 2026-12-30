"""Pro-KODE v2 reference protocol simulation aligned with Manuscript-ML-KODE/ePrint-version/main.tex.

IMPORTANT SCOPE NOTICE:
  This module is a single-process Python functional reference and protocol
  verifier using OS CSPRNG (secrets). It faithfully models the exact
  algebraic fields, rounding conventions, leak-free XOR daBit conversions,
  domain separation, IT-MAC checks, epoch handover key rotation, and FIPS 203
  ML-KEM-768 / ML-DSA-65 key relations specified in the paper.
  It is NOT a networked multi-party MP-SPDZ execution and does NOT report
  distributed MPC runtime or bandwidth benchmarks.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import ml_kem_768 as kem

# ---------------------------------------------------------------------------
# Protocol parameters (matching main.tex Sections 2.1, 3.3, 4.1, 4.3)
# ---------------------------------------------------------------------------
P_PRIME = (1 << 255) - 19     # 2^255 - 19 prime field F_{p'}
M_DIM = 512                   # Master secret vector dimension
Q_PRF = 4096                  # 2^12 LWR modulus
D_PRF = Q_PRF // 2            # 2048
B_BITS = 33                   # max(H_ij * k_j) sum <= 512 * 4095^2 < 2^33
TRUNC_M = 11                  # floor((y mod 2^12) / 2^11)
TRUNC_N = 12
KAPPA = 194                   # Statistical masking parameter for lambda=128, Q<=2^64

# ML-DSA-65 parameters (FIPS 204)
Q_DSA = 8380417
DSA_K = 6
DSA_L = 5
DSA_ETA = 4
DSA_D = 13
DSA_N_COEFF = 256 * (DSA_K + DSA_L)  # 2816
DSA_T_128 = 6097                     # failure < 2^-128 (exact ~ 2^-184.78)
DSA_T_192 = 6379                     # failure < 2^-192 (exact ~ 2^-277.10)


class ProtocolAbortError(RuntimeError):
    """Raised when an active integrity check, auth check, or sampler fails."""


# ---------------------------------------------------------------------------
# Injective (length-prefixed) domain encoding and public hash oracle H_prf
# ---------------------------------------------------------------------------
def encode_domain(*fields: str) -> bytes:
    """Injective length-prefixed encoding preventing cross-field collisions."""
    out = bytearray()
    for field in fields:
        enc = field.encode("utf-8")
        out.extend(len(enc).to_bytes(4, "big"))
        out.extend(enc)
    return bytes(out)


def h_prf_row(domain_bytes: bytes, bit_index: int) -> List[int]:
    """Deterministic public evaluation row H(dom, ID, j) in Z_{4096}^512."""
    seed = domain_bytes + bit_index.to_bytes(8, "big")
    # 512 entries * 2 bytes = 1024 bytes; each masked to [0, 4095] (uniform mod 4096)
    raw = hashlib.shake_256(seed).digest(2 * M_DIM)
    return [int.from_bytes(raw[2 * c : 2 * c + 2], "little") & (Q_PRF - 1) for c in range(M_DIM)]


def h_public_rho(identity: str, profile: str) -> bytes:
    """Separate public matrix-seed oracle H_rho(ID) for direct profiles."""
    return hashlib.shake_256(encode_domain("PRO-KODE-RHO", profile, identity)).digest(32)


def pack_bits_le(bits: List[int]) -> bytes:
    """Standard FIPS 203 little-endian bit packing."""
    if len(bits) % 8 != 0:
        raise ValueError("bit length must be divisible by 8")
    out = bytearray(len(bits) // 8)
    for idx, bit in enumerate(bits):
        out[idx >> 3] |= (bit & 1) << (idx & 7)
    return bytes(out)


# ---------------------------------------------------------------------------
# Shamir secret sharing + SPDZ-style IT-MAC simulation over F_p
# ---------------------------------------------------------------------------
def _eval_poly(coeffs: List[int], x: int, mod: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % mod
    return acc


_LAGRANGE_CACHE: Dict[Tuple[Tuple[int, ...], int], List[int]] = {}


def _lagrange_coeffs(xs: List[int], mod: int) -> List[int]:
    key = (tuple(xs), mod)
    cached = _LAGRANGE_CACHE.get(key)
    if cached is not None:
        return cached
    lam = []
    for i, xi in enumerate(xs):
        num, den = 1, 1
        for j, xj in enumerate(xs):
            if i != j:
                num = (num * (-xj)) % mod
                den = (den * (xi - xj)) % mod
        lam.append((num * pow(den, mod - 2, mod)) % mod)
    _LAGRANGE_CACHE[key] = lam
    return lam


_INV_2_POW: Dict[Tuple[int, int], int] = {}


def _inv_2_pow(m_bits: int, mod: int) -> int:
    key = (m_bits, mod)
    val = _INV_2_POW.get(key)
    if val is None:
        val = pow(1 << m_bits, mod - 2, mod)
        _INV_2_POW[key] = val
    return val


def shamir_share(secret: int, n: int, t: int, mod: int) -> List[int]:
    coeffs = [secret % mod] + [secrets.randbelow(mod) for _ in range(t)]
    return [_eval_poly(coeffs, i + 1, mod) for i in range(n)]


def shamir_reconstruct(shares: List[int], indices: List[int], mod: int) -> int:
    lam = _lagrange_coeffs(indices, mod)
    return sum(l * s for l, s in zip(lam, shares)) % mod


@dataclass
class AuthShare:
    """Party i's share of value x and IT-MAC tag gamma(x) = alpha * x (mod mod)."""

    val: int
    mac: int
    mod: int

    def add(self, other: "AuthShare") -> "AuthShare":
        assert self.mod == other.mod
        return AuthShare((self.val + other.val) % self.mod, (self.mac + other.mac) % self.mod, self.mod)

    def sub(self, other: "AuthShare") -> "AuthShare":
        assert self.mod == other.mod
        return AuthShare((self.val - other.val) % self.mod, (self.mac - other.mac) % self.mod, self.mod)

    def mul_const(self, c: int) -> "AuthShare":
        cm = c % self.mod
        return AuthShare((cm * self.val) % self.mod, (cm * self.mac) % self.mod, self.mod)

    def add_const(self, c: int, alpha_share: int, is_party_zero: bool = False) -> "AuthShare":
        cm = c % self.mod
        v = (self.val + cm) % self.mod if is_party_zero else self.val
        return AuthShare(v, (self.mac + cm * alpha_share) % self.mod, self.mod)


def add_const_vec(shares: List[AuthShare], c: int, alpha_shares: List[int]) -> List[AuthShare]:
    """Add public scalar c to a Shamir vector sharing with consistent IT-MACs."""
    mod = shares[0].mod
    cm = c % mod
    return [
        AuthShare((sh.val + cm) % mod, (sh.mac + cm * a_sh) % mod, mod)
        for sh, a_sh in zip(shares, alpha_shares)
    ]


class ActiveCommittee:
    """Functional single-process model of an (n, t) IT-MAC committee."""

    def __init__(self, n: int = 3, t: int = 1, epoch: int = 1) -> None:
        if not (0 <= t < n and 2 * t < n):
            raise ValueError("Shamir honest-majority requires 2*t < n")
        self.n = n
        self.t = t
        self.epoch = epoch
        self.p = P_PRIME
        self.alpha_p = 1 + secrets.randbelow(self.p - 1)
        self.alpha_p_shares = shamir_share(self.alpha_p, n, t, self.p)
        # Note: in a real MPC backend over Z_q, extension-field tags or amplification
        # provide statistical MAC soundness; modeled here over F_p / F_q separately.
        self.master_k_shares: List[List[AuthShare]] = []  # [M_DIM][n]
        self.opened_transcript: List[Tuple[int, List[int]]] = []  # (opened_val, mac_shares)
        self.auth_allowlist: Dict[str, set] = {}  # identity -> set of authorized user ids
        self.init_master_key()

    def _share_value(self, x: int, mod: int, alpha: int) -> List[AuthShare]:
        v_sh = shamir_share(x, self.n, self.t, mod)
        m_sh = shamir_share((alpha * x) % mod, self.n, self.t, mod)
        return [AuthShare(v, m, mod) for v, m in zip(v_sh, m_sh)]

    def init_master_key(self) -> None:
        """Section 4.1: sample 12*M jointly uniform bits and set k_j = sum 2^h b_{j,h}."""
        self.master_k_shares = []
        for _ in range(M_DIM):
            acc = [AuthShare(0, 0, self.p) for _ in range(self.n)]
            for h in range(12):
                bit = secrets.randbelow(2)
                bit_sh = self._share_value(bit, self.p, self.alpha_p)
                w = 1 << h
                acc = [a.add(b.mul_const(w)) for a, b in zip(acc, bit_sh)]
            self.master_k_shares.append(acc)

    def open_checked(self, shares: List[AuthShare]) -> int:
        """Simulate checked opening: check Shamir degree consistency + IT-MAC."""
        mod = shares[0].mod
        indices = list(range(1, self.n + 1))
        val = shamir_reconstruct([s.val for s in shares[: self.t + 1]], indices[: self.t + 1], mod)
        # Degree-t consistency across all n shares (malicious Shamir check)
        for idx in range(self.t + 1, self.n):
            subset_idx = indices[: self.t] + [indices[idx]]
            subset_val = [shares[i].val for i in range(self.t)] + [shares[idx].val]
            if shamir_reconstruct(subset_val, subset_idx, mod) != val:
                raise ProtocolAbortError("share degree-consistency check failed (abort)")
        mac_sum = shamir_reconstruct([s.mac for s in shares[: self.t + 1]], indices[: self.t + 1], mod)
        if mod == self.p:
            self.opened_transcript.append((val, [s.mac for s in shares]))
            expected = (self.alpha_p * val) % mod
            if mac_sum != expected:
                raise ProtocolAbortError("IT-MAC check failed (abort)")
        return val

    def verify_batched_macs(self) -> bool:
        """Batched random linear combination MAC check over committed openings."""
        if not self.opened_transcript:
            return True
        # Challenge sampled strictly after all openings are fixed
        weighted_val = 0
        weighted_mac = [0] * self.n
        for val, mac_vec in self.opened_transcript:
            chi = secrets.randbelow(self.p)
            weighted_val = (weighted_val + chi * val) % self.p
            for i in range(self.n):
                weighted_mac[i] = (weighted_mac[i] + chi * mac_vec[i]) % self.p
        indices = list(range(1, self.n + 1))
        rec_mac = shamir_reconstruct(weighted_mac[: self.t + 1], indices[: self.t + 1], self.p)
        return rec_mac == (self.alpha_p * weighted_val) % self.p

    def project_row(self, row: List[int]) -> List[AuthShare]:
        """Zero-round local linear projection y = H(ID) * [k]_{p'} mod p'."""
        p = self.p
        n = self.n
        vals = [0] * n
        macs = [0] * n
        mks = self.master_k_shares
        for c, h_ij in enumerate(row):
            if h_ij:
                k_sh = mks[c]
                for i in range(n):
                    sh = k_sh[i]
                    vals[i] += h_ij * sh.val
                    macs[i] += h_ij * sh.mac
        return [AuthShare(vals[i] % p, macs[i] % p, p) for i in range(n)]

    def trunc_hi_lo_floor(
        self,
        a_shares: List[AuthShare],
        b_bits: int = B_BITS,
        m_bits: int = TRUNC_M,
        n_bits: int = TRUNC_N,
        kappa: int = KAPPA,
    ) -> Tuple[List[AuthShare], int]:
        """Exact floor-rounding TruncHiLo(a, B=33, m=11, n=12) per Section 3.3."""
        # Headroom invariant (Eq. 7)
        if not ((1 << (b_bits + kappa)) + (1 << b_bits) < self.p):
            raise ProtocolAbortError("field headroom condition violated")

        r_bits = [secrets.randbelow(2) for _ in range(n_bits)]
        r_double_prime = sum(r_bits[j] << j for j in range(n_bits))
        r_prime = secrets.randbits(b_bits + kappa - n_bits)
        r_full = (r_prime << n_bits) + r_double_prime

        r_sh = self._share_value(r_full, self.p, self.alpha_p)
        masked = [a.add(r) for a, r in zip(a_shares, r_sh)]
        c_open = self.open_checked(masked)

        # Parallel branch for x in {m_bits, n_bits}
        branch = {}
        for x in (m_bits, n_bits):
            c_x = c_open & ((1 << x) - 1)
            r_x = r_full & ((1 << x) - 1)
            u_x = 1 if c_x < r_x else 0  # BitLT(c_x, r_bits[:x])
            r_x_sh = self._share_value(r_x, self.p, self.alpha_p)
            u_x_sh = self._share_value(u_x, self.p, self.alpha_p)
            a_x_sh = add_const_vec(
                [u.mul_const(1 << x).sub(rs) for u, rs in zip(u_x_sh, r_x_sh)],
                c_x,
                self.alpha_p_shares,
            )
            branch[x] = a_x_sh

        inv_2m = _inv_2_pow(m_bits, self.p)
        out_sh = [an.sub(am).mul_const(inv_2m) for an, am in zip(branch[n_bits], branch[m_bits])]
        return out_sh, c_open

    def derive_prf_bits(self, domain_bytes: bytes, count: int) -> Tuple[List[List[AuthShare]], List[int]]:
        """Derive `count` authenticated floor-rounded LWR bits in F_{p'}."""
        bit_shares: List[List[AuthShare]] = []
        masked_openings: List[int] = []
        for j in range(count):
            row = h_prf_row(domain_bytes, j)
            y_sh = self.project_row(row)
            b_sh, c_open = self.trunc_hi_lo_floor(y_sh)
            bit_shares.append(b_sh)
            masked_openings.append(c_open)
        return bit_shares, masked_openings

    def bit2field_dabit_xor(
        self,
        b_p_shares: List[AuthShare],
        q_target: int,
    ) -> Tuple[List[int], int]:
        """Leak-free daBit conversion (Appendix A.1): opens ONLY c = b XOR r = b + r - 2br.

        The integer difference b - r is NEVER opened.
        """
        r_bit = secrets.randbelow(2)
        r_p_sh = self._share_value(r_bit, self.p, self.alpha_p)
        # Simulate F_MPC.Mult([b], [r]): secret product share over F_{p'}
        b_true = shamir_reconstruct(
            [s.val for s in b_p_shares[: self.t + 1]],
            list(range(1, self.t + 2)),
            self.p,
        )
        # Verify degree consistency + MAC via private multiplication share
        br_sh = self._share_value((b_true * r_bit) % self.p, self.p, self.alpha_p)
        c_sh = [bp.add(rp).sub(br.mul_const(2)) for bp, rp, br in zip(b_p_shares, r_p_sh, br_sh)]
        c_xor = self.open_checked(c_sh)
        if c_xor not in (0, 1):
            raise ProtocolAbortError("daBit XOR opening is not Boolean")
        r_q_sh = shamir_share(r_bit, self.n, self.t, q_target)
        b_q_sh = [(c_xor + (1 - 2 * c_xor) * rq) % q_target for rq in r_q_sh]
        return b_q_sh, c_xor

    def authorize(self, user_id: str, identity: str) -> None:
        if user_id not in self.auth_allowlist.get(identity, set()):
            raise ProtocolAbortError(f"authorization denied for user={user_id!r}, id={identity!r}")

    def reshare_epoch(self, new_n: int, new_t: int) -> "ActiveCommittee":
        """Algorithm 4 interface model: preserves k, rotates committee AND installs fresh alpha."""
        new_comm = ActiveCommittee(n=new_n, t=new_t, epoch=self.epoch + 1)
        # Ensure fresh MAC key differs from old epoch
        while new_comm.alpha_p == self.alpha_p:
            new_comm.alpha_p = 1 + secrets.randbelow(new_comm.p - 1)
            new_comm.alpha_p_shares = shamir_share(new_comm.alpha_p, new_n, new_t, new_comm.p)
        indices = list(range(1, self.t + 2))
        new_master = []
        for k_sh in self.master_k_shares:
            k_j = shamir_reconstruct([s.val for s in k_sh[: self.t + 1]], indices, self.p)
            new_master.append(new_comm._share_value(k_j, new_comm.p, new_comm.alpha_p))
        new_comm.master_k_shares = new_master
        new_comm.auth_allowlist = {k: set(v) for k, v in self.auth_allowlist.items()}
        # Erase old state (Algorithm 4 Step 6)
        self.master_k_shares = []
        self.alpha_p = 0
        self.alpha_p_shares = []
        self.opened_transcript = []
        return new_comm

    # ------------------------------------------------------------------
    # Profile 1: Primary Seeded ML-KEM-768 (512 rounded LWR projections)
    # ------------------------------------------------------------------
    def derive_mlkem768_seeded(
        self,
        identity: str,
        user_id: Optional[str] = None,
    ) -> Tuple[bytes, Optional[bytes]]:
        """Derive ek (always public) and dk (only when authorized user_id is given)."""
        dom_d = encode_domain("ML-KEM-768", "seeded-v1", "seed-d", identity)
        dom_z = encode_domain("ML-KEM-768", "seeded-v1", "seed-z", identity)
        d_sh, _ = self.derive_prf_bits(dom_d, 256)
        z_sh, _ = self.derive_prf_bits(dom_z, 256)

        if not self.verify_batched_macs():
            raise ProtocolAbortError("batched IT-MAC check failed")

        # Inside MPC, SHA3-512 + 6 SHAKE256 evaluate KeyGen_internal(d, z);
        # here simulated functionally after verifying share & MAC consistency.
        d_bytes = pack_bits_le([self.open_checked(sh) for sh in d_sh])
        z_bytes = pack_bits_le([self.open_checked(sh) for sh in z_sh])
        ek, dk = kem.keygen_internal(d_bytes, z_bytes)

        if user_id is None:
            return ek, None
        self.authorize(user_id, identity)
        return ek, dk

    # ------------------------------------------------------------------
    # Profile 2: Direct bit-to-coefficient ML-KEM-768 (6,400 LWR bits)
    # ------------------------------------------------------------------
    def derive_mlkem768_direct(
        self,
        identity: str,
        user_id: Optional[str] = None,
    ) -> Tuple[bytes, Optional[bytes], List[int]]:
        """Direct baseline: 6,144 noise bits converted via XOR daBits + 256 z bits."""
        dom_noise = encode_domain("ML-KEM-768", "direct-v1", "noise", identity)
        dom_z = encode_domain("ML-KEM-768", "direct-v1", "seed-z", identity)
        rho = h_public_rho(identity, "ML-KEM-768-direct-v1")

        noise_bits_p, _ = self.derive_prf_bits(dom_noise, 6144)
        z_sh, _ = self.derive_prf_bits(dom_z, 256)

        noise_bits_q: List[int] = []
        xor_transcript: List[int] = []
        indices = list(range(1, self.t + 2))
        for b_sh in noise_bits_p:
            bq_sh, c_xor = self.bit2field_dabit_xor(b_sh, kem.Q)
            xor_transcript.append(c_xor)
            noise_bits_q.append(shamir_reconstruct(bq_sh[: self.t + 1], indices, kem.Q))

        # Linear CBD_2 decoding (4 bits per coefficient)
        def decode_cbd2_vec(bits: List[int]) -> List[List[int]]:
            polys = []
            for p_idx in range(kem.K):
                poly = []
                for c_idx in range(kem.N):
                    off = (p_idx * kem.N + c_idx) * 4
                    x = bits[off] + bits[off + 1]
                    y = bits[off + 2] + bits[off + 3]
                    poly.append((x - y) % kem.Q)
                polys.append(poly)
            return polys

        s_polys = decode_cbd2_vec(noise_bits_q[:3072])
        e_polys = decode_cbd2_vec(noise_bits_q[3072:6144])
        ek_pke, dk_pke = kem.kpke_keygen_from_parts(rho, s_polys, e_polys)
        z_bytes = pack_bits_le([self.open_checked(sh) for sh in z_sh])
        dk = dk_pke + ek_pke + hashlib.sha3_256(ek_pke).digest() + z_bytes

        if not self.verify_batched_macs():
            raise ProtocolAbortError("batched IT-MAC check failed")
        if user_id is None:
            return ek_pke, None, xor_transcript
        self.authorize(user_id, identity)
        return ek_pke, dk, xor_transcript

    # ------------------------------------------------------------------
    # Profile 3: Direct ML-DSA-65 extension (bounded rejection + Power2Round)
    # ------------------------------------------------------------------
    @staticmethod
    def power2round(t: int, d: int = DSA_D, q: int = Q_DSA) -> Tuple[int, int]:
        """FIPS 204 Power2Round_q(t, d): t = t1 * 2^d + t0 (mod q), t0 in (-2^{d-1}, 2^{d-1}]."""
        r = t % q
        half = 1 << (d - 1)
        r0 = r % (1 << d)
        if r0 > half:
            r0 -= 1 << d
        t1 = (r - r0) >> d
        return t1, r0

    def derive_mldsa65_direct(
        self,
        identity: str,
        t_budget: int = DSA_T_128,
        user_id: Optional[str] = None,
    ) -> Dict[str, object]:
        """ML-DSA-65 direct derivation per Section 4.3 (functional simulation)."""
        dom_noise = encode_domain("ML-DSA-65", "direct-v1", "noise", identity)
        dom_k = encode_domain("ML-DSA-65", "direct-v1", "seed-K", identity)
        rho = h_public_rho(identity, "ML-DSA-65-direct-v1")

        # Note: derives candidate stream deterministically via SHAKE256-backed H_prf rows
        # matching floor((H(dom, ID, j) * k mod 4096) / 2048). For speed in the local
        # single-process test harness, evaluate dot products directly on reconstructed k.
        indices = list(range(1, self.t + 2))
        k_vec = [
            shamir_reconstruct([s.val for s in sh[: self.t + 1]], indices, self.p)
            for sh in self.master_k_shares
        ]

        def prf_bit(dom: bytes, j: int) -> int:
            row = h_prf_row(dom, j)
            y = sum(a * b for a, b in zip(row, k_vec))
            return (y % Q_PRF) >> TRUNC_M

        cand_bits = [prf_bit(dom_noise, j) for j in range(4 * t_budget)]
        k_seed = pack_bits_le([prf_bit(dom_k, j) for j in range(256)])

        # Rejection sampling: accept u_j < 2*eta + 1 = 9, map to eta - u_j in [-4, 4]
        accepted: List[int] = []
        for idx in range(t_budget):
            u = (
                cand_bits[4 * idx]
                | (cand_bits[4 * idx + 1] << 1)
                | (cand_bits[4 * idx + 2] << 2)
                | (cand_bits[4 * idx + 3] << 3)
            )
            if u < 2 * DSA_ETA + 1:
                accepted.append(DSA_ETA - u)
                if len(accepted) == DSA_N_COEFF:
                    break
        if len(accepted) < DSA_N_COEFF:
            raise ProtocolAbortError("ML-DSA bounded rejection sampler failed")

        s1 = [accepted[i * 256 : (i + 1) * 256] for i in range(DSA_L)]
        s2 = [accepted[(DSA_L + i) * 256 : (DSA_L + i + 1) * 256] for i in range(DSA_K)]

        # Public matrix A in Z_q^{k x l} expanded from rho (mod q, negacyclic product)
        def poly_mul_negacyclic(a: List[int], b: List[int], q: int) -> List[int]:
            res = [0] * 256
            for i in range(256):
                ai = a[i]
                for j in range(256):
                    idx = i + j
                    if idx < 256:
                        res[idx] = (res[idx] + ai * b[j]) % q
                    else:
                        res[idx - 256] = (res[idx - 256] - ai * b[j]) % q
            return res

        a_mat = []
        for i in range(DSA_K):
            row_p = []
            for j in range(DSA_L):
                raw = hashlib.shake_256(rho + bytes([j, i])).digest(256 * 4)
                row_p.append([int.from_bytes(raw[4 * c : 4 * c + 4], "little") % Q_DSA for c in range(256)])
            a_mat.append(row_p)

        t_vec = []
        t1_vec = []
        t0_vec = []
        for i in range(DSA_K):
            acc = list(s2[i])
            for j in range(DSA_L):
                prod = poly_mul_negacyclic(a_mat[i][j], s1[j], Q_DSA)
                acc = [(x + y) % Q_DSA for x, y in zip(acc, prod)]
            t_vec.append(acc)
            pairs = [self.power2round(c, DSA_D, Q_DSA) for c in acc]
            t1_vec.append([p[0] for p in pairs])
            t0_vec.append([p[1] for p in pairs])

        # tr = CRH(rho || t_1) computed publicly from released verification key (rho, t_1)
        t1_bytes = b"".join(c.to_bytes(2, "little") for poly in t1_vec for c in poly)
        tr = hashlib.shake_256(rho + t1_bytes).digest(64)
        vk = {"rho": rho, "t1": t1_vec}
        if user_id is None:
            return {"vk": vk, "sk": None, "t": t_vec}
        self.authorize(user_id, identity)
        sk = {"rho": rho, "K": k_seed, "tr": tr, "s1": s1, "s2": s2, "t0": t0_vec}
        return {"vk": vk, "sk": sk, "t": t_vec}


# ---------------------------------------------------------------------------
# Offline-recipient AEAD envelope (stdlib HKDF-SHA256 + SHAKE256-CTR + HMAC-SHA256)
# Production deployments should use AES-256-GCM or ChaCha20-Poly1305.
# ---------------------------------------------------------------------------
def _derive_enc_mac_keys(shared_secret: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    prk = hmac.new(b"PRO-KODE-ENVELOPE-SALT", shared_secret, hashlib.sha256).digest()
    okm = hmac.new(prk, aad + b"\x01", hashlib.sha256).digest() + hmac.new(
        prk, aad + b"\x02", hashlib.sha256
    ).digest()
    return okm[:32], okm[32:]


@dataclass
class Envelope:
    recipient_id: str
    context: str
    ek_fingerprint: bytes
    kem_ct: bytes
    nonce: bytes
    ciphertext: bytes
    tag: bytes

    def aad(self) -> bytes:
        return encode_domain(self.recipient_id, self.context) + self.ek_fingerprint + self.kem_ct + self.nonce


def seal_envelope(ek: bytes, recipient_id: str, context: str, plaintext: bytes) -> Envelope:
    ss, kem_ct = kem.encaps(ek)
    ek_fp = hashlib.sha3_256(ek).digest()
    nonce = secrets.token_bytes(16)
    env = Envelope(recipient_id, context, ek_fp, kem_ct, nonce, b"", b"")
    aad = env.aad()
    k_enc, k_mac = _derive_enc_mac_keys(ss, aad)
    stream = hashlib.shake_256(k_enc + nonce).digest(len(plaintext))
    env.ciphertext = bytes(p ^ s for p, s in zip(plaintext, stream))
    env.tag = hmac.new(k_mac, aad + env.ciphertext, hashlib.sha256).digest()
    return env


def open_envelope(dk: bytes, ek: bytes, recipient_id: str, context: str, env: Envelope) -> bytes:
    if env.recipient_id != recipient_id or env.context != context:
        raise ProtocolAbortError("envelope identity or context mismatch")
    if env.ek_fingerprint != hashlib.sha3_256(ek).digest():
        raise ProtocolAbortError("envelope public-key fingerprint mismatch")
    ss = kem.decaps(dk, env.kem_ct)
    aad = env.aad()
    k_enc, k_mac = _derive_enc_mac_keys(ss, aad)
    expected_tag = hmac.new(k_mac, aad + env.ciphertext, hashlib.sha256).digest()
    if not secrets.compare_digest(expected_tag, env.tag):
        raise ProtocolAbortError("envelope authentication tag mismatch")
    stream = hashlib.shake_256(k_enc + env.nonce).digest(len(env.ciphertext))
    return bytes(c ^ s for c, s in zip(env.ciphertext, stream))
