"""Self-contained pure-Python NIST FIPS 203 ML-KEM-768 reference implementation.

Implements exact ML-KEM-768 algorithms from FIPS 203 (August 2024):
  - KeyGen_internal (Alg. 16), KeyGen (Alg. 19)
  - Encaps_internal (Alg. 17), Encaps (Alg. 20)
  - Decaps_internal (Alg. 18), Decaps (Alg. 21)
  - NTT (Alg. 9), NTT^-1 (Alg. 10), MultiplyNTTs (Alg. 11), BaseCaseMultiply (Alg. 12)
  - SampleNTT (Alg. 7), SamplePolyCBD_eta (Alg. 8)
  - ByteEncode_d (Alg. 5), ByteDecode_d (Alg. 6), Compress_d / Decompress_d

Pure Python standard library only (hashlib, secrets). Intended for functional
verification and interoperability testing, NOT constant-time production use.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import List, Tuple

Q = 3329
N = 256
# ML-KEM-768 parameter set (FIPS 203 Table 2)
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

EK_BYTES = 384 * K + 32          # 1184
DK_PKE_BYTES = 384 * K           # 1152
DK_BYTES = 768 * K + 96          # 2400
CT_BYTES = 32 * (DU * K + DV)    # 1088

ZETA = 17  # primitive 256th root of unity mod 3329


def _bit_rev7(x: int) -> int:
    r = 0
    for i in range(7):
        r |= ((x >> i) & 1) << (6 - i)
    return r


ZETAS = [pow(ZETA, _bit_rev7(i), Q) for i in range(128)]
ZETAS_BASE = [pow(ZETA, 2 * _bit_rev7(i) + 1, Q) for i in range(128)]
INV_128 = pow(128, Q - 2, Q)  # 3303


def _h(data: bytes) -> bytes:
    """FIPS 203 H(s) = SHA3-256(s)."""
    return hashlib.sha3_256(data).digest()


def _g(data: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 G(c) = SHA3-512(c) -> (a, b)."""
    out = hashlib.sha3_512(data).digest()
    return out[:32], out[32:]


def _j(data: bytes) -> bytes:
    """FIPS 203 J(s) = SHAKE256(s, 32 bytes)."""
    return hashlib.shake_256(data).digest(32)


def _prf(eta: int, s: bytes, b: int) -> bytes:
    """FIPS 203 PRF_eta(s, b) = SHAKE256(s || byte(b), 64*eta bytes)."""
    if len(s) != 32:
        raise ValueError("PRF seed must be 32 bytes")
    return hashlib.shake_256(s + bytes([b & 0xFF])).digest(64 * eta)


def compress(d: int, x: int) -> int:
    """FIPS 203 Compress_d(x) = round((2^d / q) * x) mod 2^d."""
    x_mod = x % Q
    return ((x_mod << d) + Q // 2) // Q & ((1 << d) - 1)


def decompress(d: int, y: int) -> int:
    """FIPS 203 Decompress_d(y) = round((q / 2^d) * y)."""
    return (Q * y + (1 << (d - 1))) >> d


def bytes_to_bits(data: bytes) -> List[int]:
    """FIPS 203 BytesToBits (Alg. 3)."""
    bits: List[int] = []
    for byte in data:
        for j in range(8):
            bits.append((byte >> j) & 1)
    return bits


def bits_to_bytes(bits: List[int]) -> bytes:
    """FIPS 203 BitsToBytes (Alg. 4)."""
    if len(bits) % 8 != 0:
        raise ValueError("bit length must be a multiple of 8")
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        out[i >> 3] |= (bit & 1) << (i & 7)
    return bytes(out)


def byte_encode(d: int, coeffs: List[int]) -> bytes:
    """FIPS 203 ByteEncode_d (Alg. 5)."""
    if len(coeffs) != N:
        raise ValueError("polynomial must have 256 coefficients")
    mask_mod = Q if d == 12 else (1 << d)
    bits: List[int] = []
    for c in coeffs:
        a = c % mask_mod
        for j in range(d):
            bits.append((a >> j) & 1)
    return bits_to_bytes(bits)


def byte_decode(d: int, data: bytes) -> List[int]:
    """FIPS 203 ByteDecode_d (Alg. 6)."""
    if len(data) != 32 * d:
        raise ValueError(f"expected {32 * d} bytes for d={d}, got {len(data)}")
    bits = bytes_to_bits(data)
    m = Q if d == 12 else (1 << d)
    coeffs: List[int] = []
    for i in range(N):
        val = 0
        for j in range(d):
            val |= bits[i * d + j] << j
        coeffs.append(val % m)
    return coeffs


def sample_ntt(seed_rho: bytes, col_j: int, row_i: int) -> List[int]:
    """FIPS 203 SampleNTT(XOF(rho, j, i)) (Alg. 7)."""
    if len(seed_rho) != 32:
        raise ValueError("rho must be 32 bytes")
    # Squeeze generously from SHAKE256? Wait: FIPS 203 XOF is SHAKE128!
    stream = hashlib.shake_128(seed_rho + bytes([col_j, row_i])).digest(840)
    a: List[int] = []
    pos = 0
    while len(a) < N:
        if pos + 3 > len(stream):
            # Extremely unlikely fallback squeeze
            stream = hashlib.shake_128(seed_rho + bytes([col_j, row_i])).digest(len(stream) + 336)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = b0 + ((b1 & 0x0F) << 8)
        d2 = (b1 >> 4) + (b2 << 4)
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def sample_poly_cbd(eta: int, data: bytes) -> List[int]:
    """FIPS 203 SamplePolyCBD_eta (Alg. 8)."""
    if len(data) != 64 * eta:
        raise ValueError(f"expected {64 * eta} bytes for eta={eta}")
    bits = bytes_to_bits(data)
    f = [0] * N
    for i in range(N):
        base = 2 * i * eta
        x = sum(bits[base + j] for j in range(eta))
        y = sum(bits[base + eta + j] for j in range(eta))
        f[i] = (x - y) % Q
    return f


def ntt(f: List[int]) -> List[int]:
    """FIPS 203 NTT (Alg. 9)."""
    fh = [c % Q for c in f]
    k = 1
    length = 128
    while length >= 2:
        start = 0
        while start < N:
            zeta = ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = (zeta * fh[j + length]) % Q
                fh[j + length] = (fh[j] - t) % Q
                fh[j] = (fh[j] + t) % Q
            start += 2 * length
        length >>= 1
    return fh


def ntt_inv(fh: List[int]) -> List[int]:
    """FIPS 203 NTT^-1 (Alg. 10)."""
    f = [c % Q for c in fh]
    k = 127
    length = 2
    while length <= 128:
        start = 0
        while start < N:
            zeta = ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (zeta * (f[j + length] - t)) % Q
            start += 2 * length
        length <<= 1
    return [(c * INV_128) % Q for c in f]


def multiply_ntts(fh: List[int], gh: List[int]) -> List[int]:
    """FIPS 203 MultiplyNTTs (Alg. 11) and BaseCaseMultiply (Alg. 12)."""
    hh = [0] * N
    for i in range(128):
        a0, a1 = fh[2 * i], fh[2 * i + 1]
        b0, b1 = gh[2 * i], gh[2 * i + 1]
        gamma = ZETAS_BASE[i]
        hh[2 * i] = (a0 * b0 + a1 * b1 * gamma) % Q
        hh[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return hh


def poly_add(a: List[int], b: List[int]) -> List[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a: List[int], b: List[int]) -> List[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def expand_matrix_a_hat(rho: bytes, k: int = K) -> List[List[List[int]]]:
    """Expand A_hat[i][j] = SampleNTT(rho, j, i) matching FIPS 203 Alg. 13."""
    return [[sample_ntt(rho, j, i) for j in range(k)] for i in range(k)]


def kpke_keygen_from_parts(
    rho: bytes,
    s_polys: List[List[int]],
    e_polys: List[List[int]],
) -> Tuple[bytes, bytes]:
    """Encode K-PKE keys from (rho, s, e) in coefficient domain."""
    a_hat = expand_matrix_a_hat(rho, K)
    s_hat = [ntt(p) for p in s_polys]
    e_hat = [ntt(p) for p in e_polys]
    t_hat = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = poly_add(acc, multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(poly_add(acc, e_hat[i]))
    ek_pke = b"".join(byte_encode(12, p) for p in t_hat) + rho
    dk_pke = b"".join(byte_encode(12, p) for p in s_hat)
    return ek_pke, dk_pke


def keygen_internal(d: bytes, z: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 ML-KEM.KeyGen_internal(d, z) (Alg. 16) for ML-KEM-768."""
    if len(d) != 32 or len(z) != 32:
        raise ValueError("seeds d and z must each be 32 bytes")
    rho, sigma = _g(d + bytes([K]))
    nonce = 0
    s_polys = []
    for _ in range(K):
        s_polys.append(sample_poly_cbd(ETA1, _prf(ETA1, sigma, nonce)))
        nonce += 1
    e_polys = []
    for _ in range(K):
        e_polys.append(sample_poly_cbd(ETA1, _prf(ETA1, sigma, nonce)))
        nonce += 1
    ek_pke, dk_pke = kpke_keygen_from_parts(rho, s_polys, e_polys)
    ek = ek_pke
    dk = dk_pke + ek + _h(ek) + z
    assert len(ek) == EK_BYTES and len(dk) == DK_BYTES
    return ek, dk


def keygen() -> Tuple[bytes, bytes]:
    """FIPS 203 ML-KEM.KeyGen() (Alg. 19)."""
    return keygen_internal(secrets.token_bytes(32), secrets.token_bytes(32))


def _kpke_encrypt(ek_pke: bytes, m: bytes, r_seed: bytes) -> bytes:
    """FIPS 203 K-PKE.Encrypt (Alg. 14)."""
    if len(ek_pke) != EK_BYTES or len(m) != 32 or len(r_seed) != 32:
        raise ValueError("invalid input lengths to K-PKE.Encrypt")
    t_hat = [byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(K)]
    rho = ek_pke[384 * K :]
    # Modulus check (FIPS 203 Section 7.2)
    if b"".join(byte_encode(12, p) for p in t_hat) != ek_pke[: 384 * K]:
        raise ValueError("encapsulation key failed FIPS 203 modulus check")
    a_hat = expand_matrix_a_hat(rho, K)

    nonce = 0
    y_hat = []
    for _ in range(K):
        y_hat.append(ntt(sample_poly_cbd(ETA1, _prf(ETA1, r_seed, nonce))))
        nonce += 1
    e1 = []
    for _ in range(K):
        e1.append(sample_poly_cbd(ETA2, _prf(ETA2, r_seed, nonce)))
        nonce += 1
    e2 = sample_poly_cbd(ETA2, _prf(ETA2, r_seed, nonce))

    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = poly_add(acc, multiply_ntts(a_hat[j][i], y_hat[j]))  # A^T * y
        u.append(poly_add(ntt_inv(acc), e1[i]))

    mu = [decompress(1, bit) for bit in bytes_to_bits(m)]
    acc_v = [0] * N
    for i in range(K):
        acc_v = poly_add(acc_v, multiply_ntts(t_hat[i], y_hat[i]))
    v = poly_add(poly_add(ntt_inv(acc_v), e2), mu)

    c1 = b"".join(byte_encode(DU, [compress(DU, c) for c in p]) for p in u)
    c2 = byte_encode(DV, [compress(DV, c) for c in v])
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, c: bytes) -> bytes:
    """FIPS 203 K-PKE.Decrypt (Alg. 15)."""
    c1_len = 32 * DU * K
    c1, c2 = c[:c1_len], c[c1_len:]
    u = [[decompress(DU, x) for x in byte_decode(DU, c1[32 * DU * i : 32 * DU * (i + 1)])] for i in range(K)]
    v = [decompress(DV, x) for x in byte_decode(DV, c2)]
    s_hat = [byte_decode(12, dk_pke[384 * i : 384 * (i + 1)]) for i in range(K)]

    acc = [0] * N
    for i in range(K):
        acc = poly_add(acc, multiply_ntts(s_hat[i], ntt(u[i])))
    w = poly_sub(v, ntt_inv(acc))
    msg_bits = [compress(1, x) for x in w]
    return bits_to_bytes(msg_bits)


def encaps_internal(ek: bytes, m: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 ML-KEM.Encaps_internal(ek, m) (Alg. 17)."""
    if len(ek) != EK_BYTES or len(m) != 32:
        raise ValueError("invalid input lengths to Encaps_internal")
    k_shared, r_seed = _g(m + _h(ek))
    c = _kpke_encrypt(ek, m, r_seed)
    return k_shared, c


def encaps(ek: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 ML-KEM.Encaps(ek) (Alg. 20)."""
    return encaps_internal(ek, secrets.token_bytes(32))


def decaps_internal(dk: bytes, c: bytes) -> bytes:
    """FIPS 203 ML-KEM.Decaps_internal(dk, c) (Alg. 18) with implicit rejection."""
    if len(dk) != DK_BYTES or len(c) != CT_BYTES:
        raise ValueError("invalid input lengths to Decaps_internal")
    dk_pke = dk[:DK_PKE_BYTES]
    ek_pke = dk[DK_PKE_BYTES : DK_PKE_BYTES + EK_BYTES]
    h_ek = dk[DK_PKE_BYTES + EK_BYTES : DK_PKE_BYTES + EK_BYTES + 32]
    z = dk[DK_PKE_BYTES + EK_BYTES + 32 :]
    if _h(ek_pke) != h_ek:
        raise ValueError("decapsulation key failed FIPS 203 H(ek) check")

    m_prime = _kpke_decrypt(dk_pke, c)
    k_prime, r_prime = _g(m_prime + h_ek)
    k_bar = _j(z + c)
    c_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)
    # Use constant-time comparison (secrets.compare_digest) for implicit reject
    if secrets.compare_digest(c, c_prime):
        return k_prime
    return k_bar


def decaps(dk: bytes, c: bytes) -> bytes:
    """FIPS 203 ML-KEM.Decaps(dk, c) (Alg. 21)."""
    return decaps_internal(dk, c)
