"""starlight CLI — run the §7 stack end to end.

Commands:
    demo        Full Alice<->Bob pass: dossier -> observe -> reconcile ->
                extract -> mix -> ratchet -> encrypt -> decrypt, with the
                security accounting printed at every stage.
    timelock    RSW-seal a file (seal) / solve and recover it (open).
    dossier     Seal / open an observation dossier over the dev channel.
"""

from __future__ import annotations

import argparse
import getpass
import sys
import time

from . import extract, mix, timelock
from .cipher import vernam_xor, aead_encrypt, aead_decrypt
from .dossier import (ObservationDossier, PreSharedChannel,
                      seal_dossier, open_dossier)
from .ratchet import Chain
from .reconcile import reconcile
from .source import SimulatedPulsar, Window, median_extract, decimate
from .windows import WindowLedger, next_window


# ---------------------------------------------------------------------------
# demo
# ---------------------------------------------------------------------------

def cmd_demo(args) -> int:
    msg = args.message.encode()
    print("== 1. bootstrap (§4.2) ==")
    d = ObservationDossier(source_id=args.source, n_pulses=args.pulses,
                           toeplitz_seed_hex="736eed5eed")
    ch = PreSharedChannel(b"dev-bootstrap-passphrase")
    blob = seal_dossier(d, ch)
    bob_d = open_dossier(blob, ch)
    assert bob_d.canon() == d.canon()
    print(f"   dossier for {d.source_id}: {len(blob)}B, "
          f"fingerprint {d.fingerprint()}")

    print("== 2. observe (§2.2) ==")
    w = next_window(d.source_id, epoch=0, n_pulses=d.n_pulses,
                    decimate=d.decimate, start_utc=args.start_utc)
    sky = SimulatedPulsar.twin(seed=b"shared-sky-demo")[0]
    alice_pulses, bob_pulses = sky.observe(w)
    a_raw, n_raw = median_extract(decimate(alice_pulses, d.decimate))
    b_raw, _ = median_extract(decimate(bob_pulses, d.decimate))
    a_list = [(a_raw >> i) & 1 for i in range(n_raw)]
    b_list = [(b_raw >> i) & 1 for i in range(n_raw)]
    ber = sum(x != y for x, y in zip(a_list, b_list)) / n_raw
    print(f"   {d.n_pulses} pulses -> decimate {d.decimate} -> "
          f"{n_raw} raw bits/receiver; inter-receiver BER {ber:.3%}")

    print("== 3. reconcile (§6.3) ==")
    rec = reconcile(a_list, b_list, block_size=d.reconcile_block,
                    seed=b"w0")
    residual = sum(x != y for x, y in zip(a_list, rec.bits))
    print(f"   fixed {rec.flips} errors, residual {residual}; "
          f"public leak {rec.leaked_bits} bits")

    print("== 4. extract (§2.3) ==")
    h_inf = extract.min_entropy_per_bit(a_raw, n_raw)
    k = h_inf * n_raw - rec.credit_bits        # deduct reconciliation leak
    eps = 2.0 ** -d.epsilon_exp
    m = extract.lhl_output_len(k, eps)
    print(f"   min-entropy {h_inf:.3f} bits/bit -> k = {k:.0f} bits; "
          f"LHL m = {m} bits at eps=2^-{d.epsilon_exp}")
    if m < 288:                               # 32B mixing + minimum pad
        print("   !! budget too small — lengthen the window or lower eps",
              file=sys.stderr)
        return 2
    star_bits = extract.extract_key(
        a_raw, n_raw, k, epsilon=eps,
        seed=bytes.fromhex(d.toeplitz_seed_hex))
    print(f"   extracted {len(star_bits)}B uniform star bits")

    print("== 5. mix (§6.2) ==")
    # partition: first 32B seed the KDF chain, the rest is Vernam pad stock —
    # never spend the same extracted byte in two places
    seed_part, pad_stock = star_bits[:32], star_bits[32:]
    S = b"small-pre-shared-secret-demo"
    K = mix.mix_star_secret(seed_part, S)
    print(f"   HKDF(star_seed || S) -> {K.hex()[:16]}...  "
          f"(pad stock: {len(pad_stock)}B)")

    print("== 6. ratchet (§3.4) ==")
    root = mix.hkdf(K, info=b"starlight/root")
    ca, cb = Chain(root), Chain(root)
    ca.epoch_reseed(seed_part, epoch=w.epoch)
    cb.epoch_reseed(seed_part, epoch=w.epoch)
    mk_a, mk_b = ca.next_message_key(), cb.next_message_key()
    assert mk_a == mk_b
    print(f"   epoch {w.epoch}: MK_0 = {mk_a.hex()[:16]}...")

    print("== 7. encrypt (§2.1) ==")
    if len(msg) <= len(pad_stock):
        ct = vernam_xor(msg, pad_stock[:len(msg)])
        pt = vernam_xor(ct, pad_stock[:len(msg)])
        mode = f"vernam (perfect secrecy, budget holds: {len(pad_stock)}B stock)"
    else:
        nonce = bytes(12)                      # demo nonce; real use: random
        ct, tag = aead_encrypt(mk_a, nonce, msg, aad=w.canon())
        pt = aead_decrypt(mk_b, nonce, ct, tag, aad=w.canon())
        mode = "chacha20-poly1305 (computational fallback)"
    print(f"   mode: {mode}")
    print(f"   msg {len(msg)}B -> ct {len(ct)}B -> pt == msg: {pt == msg}")

    print("== 8. hygiene ==")
    import tempfile, os
    with tempfile.TemporaryDirectory() as td:
        led = WindowLedger(os.path.join(td, "ledger.json"))
        led.claim(w)
        print(f"   window {w.epoch}@{w.start_utc} claimed (spent: "
              f"{led.used_count()}); re-observation now raises")
        try:
            led.claim(w)
        except ValueError as e:
            print(f"   reuse guardrail: {e}")
    print("\nOK — end-to-end pass complete.")
    return 0


# ---------------------------------------------------------------------------
# timelock / dossier commands
# ---------------------------------------------------------------------------

def cmd_timelock(args) -> int:
    if args.tl_cmd == "seal":
        data = open(args.file, "rb").read()
        cap = timelock.seal(data, t=args.t, prime_bits=args.prime_bits)
        open(args.out, "wb").write(cap)
        print(f"sealed -> {args.out}: {timelock.capsule_info(cap)}")
    else:
        t0 = time.time()
        data = timelock.open_capsule(open(args.file, "rb").read())
        open(args.out, "wb").write(data)
        print(f"opened -> {args.out} in {time.time()-t0:.1f}s "
              f"({len(data)}B)")
    return 0


def cmd_dossier(args) -> int:
    pw = getpass.getpass("bootstrap passphrase: ").encode()
    ch = PreSharedChannel(pw)
    if args.d_cmd == "seal":
        d = ObservationDossier(source_id=args.source, n_pulses=args.pulses)
        open(args.out, "wb").write(seal_dossier(d, ch))
        print(f"dossier sealed -> {args.out} ({d.fingerprint()})")
    else:
        d = open_dossier(open(args.file, "rb").read(), ch)
        print(f"dossier open: {d.source_id}, {d.n_pulses} pulses/window, "
              f"eps=2^-{d.epsilon_exp}, fp {d.fingerprint()}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="starlight",
                                 description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("demo", help="end-to-end Alice<->Bob pass")
    p.add_argument("--message", default="the sky keeps its own time")
    p.add_argument("--source", default="PSR J0953+0755")
    p.add_argument("--pulses", type=int, default=65536)
    p.add_argument("--start-utc", type=int, default=1798760000)
    p.set_defaults(fn=cmd_demo)

    p = sub.add_parser("timelock", help="RSW seal/open a file")
    tl = p.add_subparsers(dest="tl_cmd", required=True)
    s = tl.add_parser("seal")
    s.add_argument("file"); s.add_argument("out")
    s.add_argument("-t", type=int, default=100000)
    s.add_argument("--prime-bits", type=int, default=512)
    o = tl.add_parser("open")
    o.add_argument("file"); o.add_argument("out")
    p.set_defaults(fn=cmd_timelock)

    p = sub.add_parser("dossier", help="seal/open observation dossier")
    dl = p.add_subparsers(dest="d_cmd", required=True)
    s = dl.add_parser("seal")
    s.add_argument("out")
    s.add_argument("--source", default="PSR J0953+0755")
    s.add_argument("--pulses", type=int, default=3844)
    o = dl.add_parser("open")
    o.add_argument("file")
    p.set_defaults(fn=cmd_dossier)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
