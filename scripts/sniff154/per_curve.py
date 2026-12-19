#!/usr/bin/env python3
"""Packet error rate of the sniffer model against SNR (signal over noise in 2 MHz), milestone M0.

Each trial: one frame of random payload with random carrier offset (+-150 kHz), sender clock (+-50 ppm), carrier phase
and start time, cut into capture units of random length, decoded by the fixed-point model. A frame counts as received
when the FCS is right and the bytes match.

    python scripts/sniff154/per_curve.py --snr -2 0 2 4 6 8 --trials 200 --length 20
"""
import argparse
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))
from espdr import genie154, phy154, sniff154  # noqa: E402


def trial(rng, snr_db, length, cfo_max, ppm_max, genie=False):
    payload = bytes(rng.integers(0, 256, length - 2, dtype=np.uint8))
    psdu = phy154.with_fcs(payload)
    t0 = 0.2e-3 + rng.uniform(0, 0.5e-6)
    dur = phy154.frame_duration(length)
    n = int((t0 + dur + 0.3e-3) * phy154.FS)
    burst = phy154.Burst(psdu, t0, cfo_hz=rng.uniform(-cfo_max, cfo_max), ppm=rng.uniform(-ppm_max, ppm_max),
                         phase=rng.uniform(0, 2 * np.pi))
    i, q = phy154.raw_stream(n, [burst], snr_db=snr_db, seed=int(rng.integers(1 << 31)))
    if genie:
        return genie154.decode(i, q, burst) == psdu, 0
    dec = sniff154.decode_units(phy154.split_units(i, q, seed=int(rng.integers(1 << 31))))
    ok = any(f.fcs_ok and f.psdu == psdu for f in dec.frames)
    false = sum(1 for f in dec.frames if f.fcs_ok and f.psdu != psdu)
    return ok, false


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snr", type=float, nargs="+", default=[-2, 0, 2, 4, 6, 8])
    ap.add_argument("--trials", type=int, default=100)
    ap.add_argument("--length", type=int, default=20, help="PSDU bytes incl. FCS")
    ap.add_argument("--cfo", type=float, default=150e3)
    ap.add_argument("--ppm", type=float, default=50.0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--genie", action="store_true", help="the ideal coherent receiver (true timing and offset) instead")
    a = ap.parse_args()
    rng = np.random.default_rng(a.seed)
    print("ideal coherent receiver (genie)" if a.genie else "sniffer model, version 1")
    print(f"PSDU {a.length} B, {a.trials} trials per point, CFO +-{a.cfo / 1e3:.0f} kHz, +-{a.ppm:.0f} ppm")
    print(" SNR dB   PER     false")
    for snr in a.snr:
        res = [trial(rng, snr, a.length, a.cfo, a.ppm, a.genie) for _ in range(a.trials)]
        per = 1 - sum(r[0] for r in res) / a.trials
        print(f"{snr:7.1f}  {per:6.3f}  {sum(r[1] for r in res):5d}")


if __name__ == "__main__":
    main()
