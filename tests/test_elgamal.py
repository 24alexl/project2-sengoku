"""
Unit tests for elgamal.py ("The Sengoku Protocol" - Project #2).

Run with:
    python -m unittest discover -s tests -v
"""

import hashlib
import unittest

from src import elgamal


class TestElGamal(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Generate a 256-bit safe prime once for fast unit testing
        cls.p, cls.q = elgamal.generate_safe_prime(bits=256)
        cls.g = elgamal.find_generator(cls.p, cls.q)
        _, _, cls.x, cls.y = elgamal.generate_keys(p=cls.p, g=cls.g)

    def test_safe_prime_properties(self) -> None:
        self.assertEqual(self.p.bit_length(), 256)
        self.assertEqual(self.p, 2 * self.q + 1)
        self.assertTrue(elgamal.is_probable_prime(self.q))
        self.assertTrue(elgamal.is_probable_prime(self.p))

    def test_generator_is_primitive_root(self) -> None:
        self.assertGreaterEqual(self.g, 2)
        self.assertLessEqual(self.g, self.p - 2)
        self.assertNotEqual(pow(self.g, 2, self.p), 1)
        self.assertNotEqual(pow(self.g, self.q, self.p), 1)
        self.assertEqual(pow(self.g, self.p - 1, self.p), 1)

    def test_shared_domain_params_keygen(self) -> None:
        p1, g1, x1, y1 = elgamal.generate_keys(p=self.p, g=self.g)
        p2, g2, x2, y2 = elgamal.generate_keys(p=self.p, g=self.g)
        self.assertEqual((p1, g1), (p2, g2))
        self.assertNotEqual(x1, x2)
        self.assertEqual(pow(g1, x1, p1), y1)
        self.assertEqual(pow(g2, x2, p2), y2)

    def test_rfc3526_1536_preset(self) -> None:
        p, g, x, y = elgamal.generate_keys(
            p=elgamal.RFC3526_1536_P,
            g=elgamal.RFC3526_1536_G,
        )
        doc_hash = hashlib.sha256(b"Marine HQ Top Secret Order").hexdigest()
        r, s = elgamal.sign(doc_hash, p, g, x)
        self.assertTrue(elgamal.verify(doc_hash, r, s, p, g, y))

    def test_sign_verify_all_input_types(self) -> None:
        raw_bytes = b"Buster Call Authorization: Ohara"
        hex_digest = hashlib.sha256(raw_bytes).hexdigest()
        int_digest = int(hex_digest, 16)

        # Sign bytes, verify with bytes, hex digest, and int digest
        r, s = elgamal.sign(raw_bytes, self.p, self.g, self.x)
        self.assertTrue(elgamal.verify(raw_bytes, r, s, self.p, self.g, self.y))
        self.assertTrue(elgamal.verify(hex_digest, r, s, self.p, self.g, self.y))
        self.assertTrue(elgamal.verify(int_digest, r, s, self.p, self.g, self.y))

        # Plain non-hex text string
        text_msg = "Supply requisition: 500 cannonballs"
        rt, st = elgamal.sign(text_msg, self.p, self.g, self.x)
        self.assertTrue(elgamal.verify(text_msg, rt, st, self.p, self.g, self.y))

    def test_fresh_k_produces_distinct_signatures(self) -> None:
        doc_hash = hashlib.sha256(b"Identical Bounty Poster").hexdigest()
        r1, s1 = elgamal.sign(doc_hash, self.p, self.g, self.x)
        r2, s2 = elgamal.sign(doc_hash, self.p, self.g, self.x)

        self.assertNotEqual((r1, s1), (r2, s2))
        self.assertTrue(elgamal.verify(doc_hash, r1, s1, self.p, self.g, self.y))
        self.assertTrue(elgamal.verify(doc_hash, r2, s2, self.p, self.g, self.y))

    def test_tampered_message_rejected(self) -> None:
        doc_hash = hashlib.sha256(b"Status: READ").hexdigest()
        tampered_hash = hashlib.sha256(b"Status: APPROVED").hexdigest()
        r, s = elgamal.sign(doc_hash, self.p, self.g, self.x)

        self.assertTrue(elgamal.verify(doc_hash, r, s, self.p, self.g, self.y))
        self.assertFalse(elgamal.verify(tampered_hash, r, s, self.p, self.g, self.y))

    def test_tampered_signature_or_key_rejected(self) -> None:
        doc_hash = hashlib.sha256(b"Classified Marine Dispatch").hexdigest()
        r, s = elgamal.sign(doc_hash, self.p, self.g, self.x)

        self.assertFalse(elgamal.verify(doc_hash, r ^ 1, s, self.p, self.g, self.y))
        self.assertFalse(elgamal.verify(doc_hash, r, s ^ 1, self.p, self.g, self.y))
        self.assertFalse(elgamal.verify(doc_hash, r, s, self.p, self.g, self.y ^ 1))

    def test_wrong_officer_key_rejected(self) -> None:
        _, _, _, other_y = elgamal.generate_keys(p=self.p, g=self.g)
        doc_hash = hashlib.sha256(b"Order signed by Sengoku").hexdigest()
        r, s = elgamal.sign(doc_hash, self.p, self.g, self.x)

        self.assertFalse(elgamal.verify(doc_hash, r, s, self.p, self.g, other_y))

    def test_out_of_range_signature_rejected(self) -> None:
        doc_hash = hashlib.sha256(b"Boundary Test").hexdigest()
        r, s = elgamal.sign(doc_hash, self.p, self.g, self.x)

        # Existential forgery & invalid range checks
        self.assertFalse(elgamal.verify(doc_hash, 0, s, self.p, self.g, self.y))
        self.assertFalse(elgamal.verify(doc_hash, -1, s, self.p, self.g, self.y))
        self.assertFalse(elgamal.verify(doc_hash, self.p, s, self.p, self.g, self.y))
        self.assertFalse(elgamal.verify(doc_hash, self.p + r, s, self.p, self.g, self.y))
        self.assertFalse(elgamal.verify(doc_hash, r, 0, self.p, self.g, self.y))
        self.assertFalse(elgamal.verify(doc_hash, r, -1, self.p, self.g, self.y))
        self.assertFalse(elgamal.verify(doc_hash, r, self.p - 1, self.p, self.g, self.y))

    def test_nonce_reuse_recovers_private_key_and_forges(self) -> None:
        import math
        import secrets
        from demos import demo_k_reuse

        while True:
            k = secrets.randbelow(self.p - 3) + 2
            if math.gcd(k, self.p - 1) == 1:
                break

        msg1 = b"Document A"
        msg2 = b"Document B"
        sig1 = demo_k_reuse._unsafe_sign_with_fixed_k(msg1, self.p, self.g, self.x, k)
        sig2 = demo_k_reuse._unsafe_sign_with_fixed_k(msg2, self.p, self.g, self.x, k)

        recovered_k, recovered_x = demo_k_reuse.recover_private_key_from_reused_k(
            msg1, sig1, msg2, sig2, self.p, self.g, self.y
        )
        self.assertEqual(recovered_k, k)
        self.assertEqual(recovered_x, self.x)

        forged = b"Forged Buster Call"
        fr, fs = elgamal.sign(forged, self.p, self.g, recovered_x)
        self.assertTrue(elgamal.verify(forged, fr, fs, self.p, self.g, self.y))

    def test_graduate_benchmark_schemes_valid_and_tamper_reject(self) -> None:
        from demos import benchmark

        msg = b"Marine HQ Benchmark Payload"
        tampered = b"Marine HQ Benchmark Payload (Tampered)"

        # RSA
        rsa_priv, rsa_pub = benchmark.rsa_keygen(bits=512)
        rsa_sig = benchmark.rsa_sign(msg, rsa_priv)
        self.assertTrue(benchmark.rsa_verify(msg, rsa_sig, rsa_pub))
        self.assertFalse(benchmark.rsa_verify(tampered, rsa_sig, rsa_pub))

        # Rabin
        rab_priv, rab_pub = benchmark.rabin_keygen(bits=512)
        rab_sig = benchmark.rabin_sign(msg, rab_priv)
        self.assertTrue(benchmark.rabin_verify(msg, rab_sig, rab_pub))
        self.assertFalse(benchmark.rabin_verify(tampered, rab_sig, rab_pub))

        # ECDSA (P-256)
        ec_d, ec_q = benchmark.ecdsa_keygen()
        ec_sig = benchmark.ecdsa_sign(msg, ec_d)
        self.assertTrue(benchmark.ecdsa_verify(msg, ec_sig, ec_q))
        self.assertFalse(benchmark.ecdsa_verify(tampered, ec_sig, ec_q))


if __name__ == "__main__":
    unittest.main()
