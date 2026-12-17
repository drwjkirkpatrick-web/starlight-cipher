"""Starlight Cipher test suite — stdlib unittest, runnable on any box:

    python3 -m unittest discover -s tests -v

Covers: extractors + LHL math (§2.3), simulator BER (§2.2), reconciliation
(§6.3), HKDF vectors (RFC 5869), chain ratchet (§3.4), ChaCha20-Poly1305
vectors (RFC 8439), Vernam rules (§2.1), RSW timelock (§3.1), dossier
seal/open (§4.2), window-ledger reuse guardrail (§6.2/§9).
"""

import os
import tempfile
import unittest

from starlight import extract, mix, timelock
from starlight.cipher import (aead_decrypt, aead_encrypt, chacha20_xor,
                              poly1305_mac, vernam_xor)
from starlight.dossier import (MLKEMChannel, ObservationDossier,
                               PreSharedChannel, open_dossier, seal_dossier)
from starlight.ratchet import Chain
from starlight.reconcile import reconcile
from starlight.source import (SimulatedPulsar, Window, decimate,
                              median_extract)
from starlight.windows import WindowLedger, next_window, schedule


class TestExtractExtractors(unittest.TestCase):
    def setUp(self):
        import random
        self.r = random.Random(1234)

    def biased(self, n, p):
        buf = bytearray((n + 7) // 8)
        for i in range(n):
            if self.r.random() < p:
                buf[i // 8] |= 1 << (i % 8)
        return int.from_bytes(bytes(buf), "little")

    def test_von_neumann_unbiases(self):
        raw = self.biased(20000, 0.7)
        out, n = extract.von_neumann(raw, 20000)
        self.assertAlmostEqual(n, 4200, delta=300)
        self.assertAlmostEqual(out.bit_count() / n, 0.5, delta=0.03)

    def test_min_entropy_estimator(self):
        self.assertAlmostEqual(
            extract.min_entropy_per_bit(self.biased(20000, 0.7), 20000),
            0.5146, delta=0.02)          # -log2(0.7)
        fair = self.biased(20000, 0.5)
        self.assertGreater(extract.min_entropy_per_bit(fair, 20000), 0.95)

    def test_lhl_sizing(self):
        # m = k - 2*log2(1/eps); 2448.3 - 128 = 2320
        self.assertEqual(extract.lhl_output_len(0.798 * 3068), 2320)
        self.assertEqual(extract.lhl_output_len(100, 2 ** -64), 0)
        with self.assertRaises(ValueError):
            extract.lhl_output_len(1000, 0)

    def test_toeplitz_linear_and_seeded(self):
        t = extract.ToeplitzExtractor(256, 128, b"s")
        a, b = self.r.getrandbits(256), self.r.getrandbits(256)
        self.assertEqual(t.extract(a ^ b), t.extract(a) ^ t.extract(b))
        same = extract.ToeplitzExtractor(256, 128, b"s")
        self.assertEqual(same.extract(a), t.extract(a))
        other = extract.ToeplitzExtractor(256, 128, b"t")
        self.assertNotEqual(other.extract(a), t.extract(a))

    def test_extract_key_budget(self):
        with self.assertRaises(ValueError):
            extract.extract_key(0b101, 3, 10.0)  # k=10 < LHL slack


class TestSource(unittest.TestCase):
    def test_twin_receivers_reference_ber(self):
        w = Window("PSR J0953+0755", 0, 1_798_760_000, 3844)
        a, b = SimulatedPulsar.twin(seed=b"ber-check")[0].observe(w)
        mism = sum(x != y for x, y in zip(a, b))
        self.assertAlmostEqual(mism / 3844, 0.0109, delta=0.006)

    def test_window_canon_deterministic(self):
        w = Window("X", 1, 2, 3, 4)
        self.assertEqual(w.canon(), Window("X", 1, 2, 3, 4).canon())
        self.assertNotEqual(w.canon(), Window("X", 1, 2, 3, 5).canon())

    def test_decimate_and_pack(self):
        bits = [i % 2 for i in range(100)]
        self.assertEqual(decimate(bits, 5), bits[::5])
        packed, n = median_extract(bits)
        self.assertEqual(n, 100)
        self.assertEqual([(packed >> i) & 1 for i in range(n)], bits)


class TestReconcile(unittest.TestCase):
    def test_converges_and_counts_leak(self):
        w = Window("S", 0, 0, 3844)
        a, b = SimulatedPulsar.twin(seed=b"rec")[0].observe(w)
        r = reconcile(a, b, seed=b"sess")
        self.assertEqual(r.bits, a)            # zero residual
        self.assertGreater(r.flips, 0)
        self.assertGreater(r.leaked_bits, r.flips)  # leak dominates fixes

    def test_length_mismatch_raises(self):
        with self.assertRaises(ValueError):
            reconcile([0, 1], [0])


class TestMixHKDF(unittest.TestCase):
    def test_rfc5869_case1(self):
        okm = mix.hkdf(bytes.fromhex("0b" * 22),
                       bytes.fromhex("000102030405060708090a0b0c"),
                       bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42).hex()
        self.assertEqual(
            okm,
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865")

    def test_mix_requires_secret(self):
        with self.assertRaises(ValueError):
            mix.mix_star_secret(b"star", b"")

    def test_star_changes_key(self):
        a = mix.mix_star_secret(b"starA", b"S" * 16)
        b = mix.mix_star_secret(b"starB", b"S" * 16)
        self.assertNotEqual(a, b)


class TestRatchet(unittest.TestCase):
    def test_mirror_chains(self):
        ca, cb = Chain(b"r" * 32), Chain(b"r" * 32)
        for ep in range(3):
            ca.epoch_reseed(bytes([ep]) * 32)
            cb.epoch_reseed(bytes([ep]) * 32)
            self.assertEqual(ca.message_keys(2), cb.message_keys(2))

    def test_divergent_star_desyncs(self):
        ca, cb = Chain(b"r" * 32), Chain(b"r" * 32)
        ca.epoch_reseed(b"x" * 32)
        cb.epoch_reseed(b"y" * 32)
        self.assertNotEqual(ca.next_message_key(), cb.next_message_key())

    def test_forward_secrecy_shape(self):
        c = Chain(b"r" * 32)
        mks = c.message_keys(4)
        self.assertEqual(len(set(mks)), 4)     # every mk distinct
        self.assertEqual(c.msg_index, 4)

    def test_repr_hides_key(self):
        self.assertNotIn(b"r" * 32, repr(Chain(b"r" * 32)).encode())


class TestCipher(unittest.TestCase):
    KEY = bytes.fromhex(
        "808182838485868788898a8b8c8d8e8f"
        "909192939495969798999a9b9c9d9e9f")
    NONCE = bytes.fromhex("070000004041424344454647")
    AAD = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    PT = bytes.fromhex(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
        "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
        "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
        "637265656e20776f756c642062652069742e")

    def test_rfc8439_a5_vector(self):
        ct, tag = aead_encrypt(self.KEY, self.NONCE, self.PT, self.AAD)
        self.assertEqual(tag.hex(), "1ae10b594f09e26a7e902ecbd0600691")
        self.assertTrue(ct.hex().startswith("d31a8d34648e60db7b86afbc53ef7ec2"))
        self.assertEqual(aead_decrypt(self.KEY, self.NONCE, ct, tag,
                                      self.AAD), self.PT)

    def test_aead_tamper_rejected(self):
        ct, tag = aead_encrypt(self.KEY, self.NONCE, b"data")
        with self.assertRaises(ValueError):
            aead_decrypt(self.KEY, self.NONCE,
                         ct[:-1] + bytes([ct[-1] ^ 1]), tag)

    def test_chacha20_block_counter_wraps(self):
        key, nonce = bytes(32), bytes(12)
        data = bytes(200)
        ct = chacha20_xor(key, nonce, data)
        self.assertEqual(chacha20_xor(key, nonce, ct), data)

    def test_vernam_rules(self):
        pad = bytes(range(256)) * 4
        m = b"never reuse a window"
        self.assertEqual(vernam_xor(vernam_xor(m, pad), pad), m)
        with self.assertRaises(ValueError):    # stretch refused
            vernam_xor(b"x" * (len(pad) + 1), pad)

    def test_poly1305_rfc8439_2_5_2(self):
        key = bytes.fromhex(
            "85d6be7857556d337f4452fe42d506a8"
            "0103808afb0db2fd4abff6af4149f51b")
        tag = poly1305_mac(b"Cryptographic Forum Research Group", key)
        self.assertEqual(tag.hex(), "a8061dc1305136c6c22b8baf0c0127a9")


class TestTimelock(unittest.TestCase):
    def test_seal_open_roundtrip(self):
        cap = timelock.seal(b"future message", t=4096, prime_bits=256)
        self.assertEqual(timelock.open_capsule(cap), b"future message")
        info = timelock.capsule_info(cap)
        self.assertEqual(info["t"], 4096)
        self.assertEqual(info["modulus_bits"], 512)

    def test_aad_bound(self):
        cap = timelock.seal(b"m", t=1024, prime_bits=256)
        with self.assertRaises(ValueError):
            timelock.open_capsule(cap, aad=b"wrong")


class TestDossier(unittest.TestCase):
    def test_seal_open_roundtrip(self):
        d = ObservationDossier("PSR J1012+5307", 65536,
                               toeplitz_seed_hex="deadbeef")
        ch = PreSharedChannel(b"x" * 24)
        back = open_dossier(seal_dossier(d, ch), ch)
        self.assertEqual(back.canon(), d.canon())
        self.assertEqual(back.fingerprint(), d.fingerprint())

    def test_wrong_passphrase_fails(self):
        d = ObservationDossier("S", 1024)
        blob = seal_dossier(d, PreSharedChannel(b"right-passphrase-1"))
        with self.assertRaises(ValueError):
            open_dossier(blob, PreSharedChannel(b"wrong-passphrase-2"))

    def test_mlkem_slot_is_loud(self):
        with self.assertRaises(NotImplementedError):
            MLKEMChannel().seal(b"payload")

    def test_short_passphrase_refused(self):
        with self.assertRaises(ValueError):
            PreSharedChannel(b"short")


class TestWindows(unittest.TestCase):
    def test_ledger_reuse_guardrail(self):
        with tempfile.TemporaryDirectory() as td:
            led = WindowLedger(os.path.join(td, "l.json"))
            w = next_window("S", 0, 100, start_utc=1_800_000_000)
            led.claim(w)
            self.assertTrue(led.is_used(w))
            with self.assertRaises(ValueError):
                led.claim(w)
            # survives reload
            led2 = WindowLedger(os.path.join(td, "l.json"))
            self.assertTrue(led2.is_used(w))

    def test_schedule_spacing(self):
        ws = schedule("S", range(4), 100, start_utc=1000, spacing_s=60)
        self.assertEqual([w.start_utc for w in ws],
                         [1000, 1060, 1120, 1180])
        self.assertEqual(len({w.canon() for w in ws}), 4)  # all distinct


if __name__ == "__main__":
    unittest.main()
