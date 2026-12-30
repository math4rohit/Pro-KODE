"""Comprehensive unit tests for Pro-KODE v2 reference implementation.

Run with:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import ml_kem_768 as kem
import pro_kode_ref as pk


class TestFIPS203MLKEM768(unittest.TestCase):
    def test_key_and_ciphertext_sizes_and_roundtrip(self) -> None:
        ek, dk = kem.keygen()
        self.assertEqual(len(ek), 1184)
        self.assertEqual(len(dk), 2400)
        ss_enc, ct = kem.encaps(ek)
        self.assertEqual(len(ct), 1088)
        self.assertEqual(len(ss_enc), 32)
        ss_dec = kem.decaps(dk, ct)
        self.assertEqual(ss_enc, ss_dec)

    def test_keygen_internal_deterministic(self) -> None:
        d = secrets.token_bytes(32)
        z = secrets.token_bytes(32)
        ek1, dk1 = kem.keygen_internal(d, z)
        ek2, dk2 = kem.keygen_internal(d, z)
        self.assertEqual(ek1, ek2)
        self.assertEqual(dk1, dk2)

    def test_implicit_rejection_matches_j_z_ct(self) -> None:
        ek, dk = kem.keygen()
        ss_enc, ct = kem.encaps(ek)
        tampered = bytearray(ct)
        tampered[0] ^= 0x01
        ss_rej = kem.decaps(dk, bytes(tampered))
        self.assertNotEqual(ss_enc, ss_rej)
        z = dk[-32:]
        expected = hashlib.shake_256(z + bytes(tampered)).digest(32)
        self.assertEqual(ss_rej, expected)

    def test_ntt_roundtrip(self) -> None:
        poly = [secrets.randbelow(kem.Q) for _ in range(kem.N)]
        self.assertEqual(kem.ntt_inv(kem.ntt(poly)), poly)

    def test_ntt_negacyclic_mul_matches_schoolbook(self) -> None:
        a = [secrets.randbelow(kem.Q) for _ in range(kem.N)]
        b = [secrets.randbelow(kem.Q) for _ in range(kem.N)]
        ntt_prod = kem.ntt_inv(kem.multiply_ntts(kem.ntt(a), kem.ntt(b)))
        sb = [0] * kem.N
        for i in range(kem.N):
            for j in range(kem.N):
                idx = i + j
                if idx < kem.N:
                    sb[idx] = (sb[idx] + a[i] * b[j]) % kem.Q
                else:
                    sb[idx - kem.N] = (sb[idx - kem.N] - a[i] * b[j]) % kem.Q
        self.assertEqual(ntt_prod, sb)


class TestProKODEProtocol(unittest.TestCase):
    def setUp(self) -> None:
        self.comm = pk.ActiveCommittee(n=3, t=1, epoch=1)
        self.comm.auth_allowlist["alice@example.org"] = {"alice"}
        self.comm.auth_allowlist["bob@example.org"] = {"bob"}

    def test_domain_encoding_injective(self) -> None:
        self.assertNotEqual(
            pk.encode_domain("a|1", "b"),
            pk.encode_domain("a", "1|b"),
        )
        self.assertNotEqual(
            pk.encode_domain("ML-KEM-768", "seeded-v1", "seed-d", "bob"),
            pk.encode_domain("ML-KEM-768", "seeded-v1", "seed-z", "bob"),
        )

    def test_master_key_uniform_bounded_z4096(self) -> None:
        indices = [1, 2]
        for sh in self.comm.master_k_shares:
            k_j = pk.shamir_reconstruct([s.val for s in sh[:2]], indices, self.comm.p)
            self.assertGreaterEqual(k_j, 0)
            self.assertLess(k_j, pk.Q_PRF)

    def test_trunc_hi_lo_exact_floor_convention(self) -> None:
        # Test boundary values including 0, 2047 (floor->0), 2048 (floor->1), 4095 (floor->1),
        # 4096 (wrap mod 4096 -> 0), and maximum 512 * 4095^2.
        for a in (0, 1, 2047, 2048, 4095, 4096, 6143, 6144, 512 * 4095 * 4095):
            a_sh = self.comm._share_value(a, self.comm.p, self.comm.alpha_p)
            b_sh, _ = self.comm.trunc_hi_lo_floor(a_sh)
            got = self.comm.open_checked(b_sh)
            expected = (a % pk.Q_PRF) >> pk.TRUNC_M
            self.assertEqual(got, expected, f"mismatch for a={a}")

    def test_dabit_xor_conversion_exact_and_no_difference_leak(self) -> None:
        # Verify exact conversion for both b=0 and b=1 and confirm transcript values
        # lie strictly in {0, 1} (never {-1, 0, 1}) and are ~50/50 for fixed b.
        indices = [1, 2]
        counts = {0: [0, 0], 1: [0, 0]}
        for b in (0, 1):
            for _ in range(200):
                b_sh = self.comm._share_value(b, self.comm.p, self.comm.alpha_p)
                bq_sh, c_xor = self.comm.bit2field_dabit_xor(b_sh, kem.Q)
                self.assertIn(c_xor, (0, 1))
                counts[b][c_xor] += 1
                got = pk.shamir_reconstruct(bq_sh[:2], indices, kem.Q)
                self.assertEqual(got, b)
        # Loose non-degeneracy check (probability of failing with fair coin < 2^-30)
        for b in (0, 1):
            self.assertGreater(counts[b][0], 50)
            self.assertGreater(counts[b][1], 50)

    def test_seeded_mlkem768_end_to_end_and_offline_envelope(self) -> None:
        # Sender retrieves pk while Bob is offline
        ek_bob, should_be_none = self.comm.derive_mlkem768_seeded("bob@example.org", user_id=None)
        self.assertIsNone(should_be_none)

        # Sender encrypts immediately
        msg = b"Confidential post-quantum document for Bob."
        env = pk.seal_envelope(ek_bob, "bob@example.org", "doc-v1", msg)

        # Bob later authenticates and receives matching dk deterministically
        ek_bob_2, dk_bob = self.comm.derive_mlkem768_seeded("bob@example.org", user_id="bob")
        self.assertEqual(ek_bob, ek_bob_2)
        self.assertIsNotNone(dk_bob)
        recovered = pk.open_envelope(dk_bob, ek_bob_2, "bob@example.org", "doc-v1", env)
        self.assertEqual(recovered, msg)

        # Different identity yields distinct public key
        ek_alice, _ = self.comm.derive_mlkem768_seeded("alice@example.org", user_id=None)
        self.assertNotEqual(ek_bob, ek_alice)

        # Negative tests: unauthorized user, wrong identity/context, altered ciphertext/tag
        with self.assertRaises(pk.ProtocolAbortError):
            self.comm.derive_mlkem768_seeded("bob@example.org", user_id="eve")
        with self.assertRaises(pk.ProtocolAbortError):
            pk.open_envelope(dk_bob, ek_bob_2, "alice@example.org", "doc-v1", env)
        with self.assertRaises(pk.ProtocolAbortError):
            pk.open_envelope(dk_bob, ek_bob_2, "bob@example.org", "wrong-ctx", env)
        bad_env = pk.Envelope(
            env.recipient_id,
            env.context,
            env.ek_fingerprint,
            env.kem_ct,
            env.nonce,
            bytes([env.ciphertext[0] ^ 1]) + env.ciphertext[1:],
            env.tag,
        )
        with self.assertRaises(pk.ProtocolAbortError):
            pk.open_envelope(dk_bob, ek_bob_2, "bob@example.org", "doc-v1", bad_env)

    def test_epoch_handover_fresh_alpha_preserves_keys(self) -> None:
        ek_e1, dk_e1 = self.comm.derive_mlkem768_seeded("bob@example.org", user_id="bob")
        old_alpha = self.comm.alpha_p
        comm_e2 = self.comm.reshare_epoch(new_n=5, new_t=2)
        # Old committee state erased; new committee has fresh MAC key
        self.assertEqual(self.comm.master_k_shares, [])
        self.assertNotEqual(comm_e2.alpha_p, old_alpha)
        ek_e2, dk_e2 = comm_e2.derive_mlkem768_seeded("bob@example.org", user_id="bob")
        self.assertEqual(ek_e1, ek_e2)
        self.assertEqual(dk_e1, dk_e2)

    def test_tampered_share_and_mac_abort(self) -> None:
        val_sh = self.comm._share_value(12345, self.comm.p, self.comm.alpha_p)
        bad_val = [pk.AuthShare(val_sh[0].val + 1, val_sh[0].mac, val_sh[0].mod)] + val_sh[1:]
        with self.assertRaises(pk.ProtocolAbortError):
            self.comm.open_checked(bad_val)
        bad_mac = [pk.AuthShare(val_sh[0].val, val_sh[0].mac + 1, val_sh[0].mod)] + val_sh[1:]
        with self.assertRaises(pk.ProtocolAbortError):
            self.comm.open_checked(bad_mac)

    def test_direct_mlkem768_roundtrip_and_determinism(self) -> None:
        # Functional check of the 6,400-bit direct baseline (exact Delta = 0)
        ek1, dk1, xor_tx = self.comm.derive_mlkem768_direct("bob@example.org", user_id="bob")
        ek2, dk2, _ = self.comm.derive_mlkem768_direct("bob@example.org", user_id="bob")
        self.assertEqual(ek1, ek2)
        self.assertEqual(dk1, dk2)
        self.assertEqual(len(xor_tx), 6144)
        self.assertTrue(set(xor_tx).issubset({0, 1}))
        ss_e, ct = kem.encaps(ek1)
        self.assertEqual(ss_e, kem.decaps(dk1, ct))

    def test_mldsa65_power2round_and_bounded_support(self) -> None:
        for t in (0, 1, 4096, 4097, pk.Q_DSA - 1, 1234567):
            t1, t0 = pk.ActiveCommittee.power2round(t, pk.DSA_D, pk.Q_DSA)
            self.assertEqual((t1 * (1 << pk.DSA_D) + t0) % pk.Q_DSA, t % pk.Q_DSA)
            self.assertGreater(t0, -(1 << (pk.DSA_D - 1)))
            self.assertLessEqual(t0, 1 << (pk.DSA_D - 1))

        out = self.comm.derive_mldsa65_direct("bob@example.org", user_id="bob")
        sk = out["sk"]
        vk = out["vk"]
        assert isinstance(sk, dict) and isinstance(vk, dict)
        self.assertEqual(len(sk["K"]), 32)
        self.assertEqual(len(sk["tr"]), 64)
        for poly in sk["s1"] + sk["s2"]:
            self.assertEqual(len(poly), 256)
            for c in poly:
                self.assertGreaterEqual(c, -pk.DSA_ETA)
                self.assertLessEqual(c, pk.DSA_ETA)


if __name__ == "__main__":
    unittest.main()
