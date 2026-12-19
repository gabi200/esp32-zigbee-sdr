#!/usr/bin/env python3
"""Version-2 (coherent) decision stage of the 802.15.4 sniffer, as a floating-point study (milestone M5, model step).

Detection and the preamble/SFD state machine stay version 1 (`espdr.sniff154`, on u = z conj(z[-2])). From the SFD on,
symbols are decided coherently on the filtered samples z (4 Msps):

  1. While the decoder walks the preamble, each zero symbol leaves 8 partial correlations with symbol 0's waveform,
     one per 2 us (8 samples). No derotation is needed for them: +-150 kHz turns by at most 108 degrees in 2 us.
  2. At the SFD's first symbol (7) the carrier offset is estimated from those partials in three steps, each resolving
     the ambiguity of the next: lag 8 samples (unambiguous to +-250 kHz), lag 16 on quarter-symbol sums after
     derotation, lag 64 on whole-symbol sums (+-31 kHz, the accurate one). The carrier phase is the angle of the
     derotated preamble correlations.
  3. Each later symbol: derotate, correlate with the 16 symbol waveforms (symbols 8..15 are the conjugates of 0..7,
     so 4 real partial sums per waveform give both), decide by the largest Re(C conj(phase)). Phase and frequency
     follow the decisions (a second-order loop); timing tracking as in version 1, on the coherent metric.

Measured on the model (PER of v1 against this, CFO +-150 kHz, +-50 ppm; "t12": detection threshold 12 instead of 16):

    python scripts/sniff154/v2_float.py --snr 4 3 2 1 0 --trials 150 --length 20

The firmware port needs z in the decoder (see docs/research/PLAN-154-SNIFFER.md, "M5 model study").
"""
from __future__ import annotations

import argparse
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))
from espdr import phy154, sniff154 as S  # noqa: E402

FS4 = 4e6
ALPHA, BETA = 0.25, 0.05        # phase loop: proportional and integral gain per symbol


def _waveforms() -> np.ndarray:
    """REF[s][n]: symbol s alone, its complex baseband at n * Tc / 2 from its start (n = 0..63). Leaving out the
    previous symbol's last Q chip (it reaches one chip into the window) makes symbols 8..15 exactly the conjugates."""
    t = np.arange(S.SYMBOL) * phy154.TC / 2
    return np.array([phy154.modulate(phy154.symbols_chips([s]), t, 0.0) for s in range(16)])


REF = _waveforms()
assert np.allclose(REF[8:], np.conj(REF[:8]))


class CoherentDecoder(S.Decoder):
    """Version 1 up to the SFD's first symbol, coherent from there. `z` is the whole stream's filtered output, indexed
    by the global output index (the same index as u)."""

    def __init__(self, z: np.ndarray, **kw):
        super().__init__(**kw)
        self.z = z
        self.cfo_log: list[float] = []
        self.coherent = False

    def _corr16(self, g0: int) -> np.ndarray:
        n = np.arange(g0, g0 + S.SYMBOL)
        return (self.z[n] * np.exp(-1j * self.w * n) * np.conj(REF)).sum(axis=1)

    def _parts(self, g0: int) -> np.ndarray:
        n = np.arange(g0, g0 + S.SYMBOL)
        return (self.z[n] * np.conj(REF[0])).reshape(8, 8).sum(axis=1)

    def _search(self) -> bool:
        before = self.state
        r = super()._search()
        if before == "SEARCH" and self.state == "SFD":
            first = self.g0 - S.SYMBOL * S.CONFIRM
            self.gs = [first + S.SYMBOL * k for k in range(S.CONFIRM)]
            self.parts = [self._parts(g) for g in self.gs]
            self.coherent = False
        return r

    def _acquire(self) -> None:
        P, G = self.parts, self.gs
        # coarse: lag 8 samples inside and across consecutive symbols
        d = sum((p[1:] * np.conj(p[:-1])).sum() for p in P)
        d += sum(P[k][0] * np.conj(P[k - 1][7]) for k in range(1, len(P)) if G[k] - G[k - 1] == S.SYMBOL)
        w = np.angle(d) / 8
        # medium: quarter-symbol sums after derotation, lag 16
        q = [np.array([sum(P[k][j] * np.exp(-1j * w * (G[k] + 8 * j + 4)) for j in (2 * i, 2 * i + 1)) for i in range(4)])
             for k in range(len(P))]
        w += np.angle(sum((x[1:] * np.conj(x[:-1])).sum() for x in q)) / 16
        # fine: whole symbols, lag 64 (only between symbols exactly one symbol apart, within a timing step)
        self.w = w
        c = [(g, self._corr16(g)[0]) for g in G]
        d = sum(c[k][1] * np.conj(c[k - 1][1]) for k in range(1, len(c)) if abs(c[k][0] - c[k - 1][0] - S.SYMBOL) <= 1)
        dw = np.angle(d) / S.SYMBOL if len(c) > 1 else 0.0
        self.w += dw
        acc = sum(v * np.exp(-1j * dw * (g + S.SYMBOL // 2)) for g, v in c)
        self.ph = acc / abs(acc)
        self.dph = 0.0
        self.coherent = True
        self.cfo_log.append(self.w * FS4 / (2 * np.pi))

    def _symbol(self):
        if not self.coherent:
            g = self.g0
            sym = super()._symbol()
            if sym == 0:
                self.gs.append(g)
                self.parts.append(self._parts(g))
            elif sym == 7:
                self._acquire()
            return sym
        if not self._have(self.g0 + S.SYMBOL + 1):
            return None
        c = self._corr16(self.g0)
        m = np.real(c * np.conj(self.ph))
        sym = int(np.argmax(m))
        on = m[sym]
        e = np.real(self._corr16(self.g0 - 1)[sym] * np.conj(self.ph))
        late = np.real(self._corr16(self.g0 + 1)[sym] * np.conj(self.ph))
        bar = on + abs(on) / 8
        self.early = self.early + 1 if e > bar else 0
        self.late = self.late + 1 if late > bar else 0
        err = np.angle(c[sym] * np.conj(self.ph))
        self.dph += BETA * err
        self.ph *= np.exp(1j * (ALPHA * err + self.dph))
        self.nsym += 1
        step = 0
        if self.early >= S.TIMING_RUN:
            step, self.early, self.late = -1, 0, 0
        elif self.late >= S.TIMING_RUN:
            step, self.early, self.late = 1, 0, 0
        self.g0 += S.SYMBOL + step
        return sym

    def _trim(self, g_unit_first: int) -> None:
        pass            # the study keeps the whole stream; the firmware's tail is a question for the port


def trial(rng, snr_db, length, cfo_max=150e3, ppm_max=50.0):
    payload = bytes(rng.integers(0, 256, length - 2, dtype=np.uint8))
    psdu = phy154.with_fcs(payload)
    t0 = 0.2e-3 + rng.uniform(0, 0.5e-6)
    n = int((t0 + phy154.frame_duration(length) + 0.3e-3) * phy154.FS)
    burst = phy154.Burst(psdu, t0, cfo_hz=rng.uniform(-cfo_max, cfo_max), ppm=rng.uniform(-ppm_max, ppm_max),
                         phase=rng.uniform(0, 2 * np.pi))
    i, q = phy154.raw_stream(n, [burst], snr_db=snr_db, seed=int(rng.integers(1 << 31)))
    units = phy154.split_units(i, q, seed=int(rng.integers(1 << 31)))
    g, zi, zq = S.front_end(i, q, 0)
    z = np.zeros(int(g[-1]) + S.SYMBOL + 2, complex)
    z[g] = zi + 1j * zq
    out, cfo = {}, []
    for name, thresh in (("v1", 16), ("v2", 16), ("v2t12", 12)):
        dec = S.Decoder() if name == "v1" else CoherentDecoder(z, thresh=thresh)
        for unit in units:
            dec.feed(S.lane(unit, thresh=thresh))
        out[name] = any(f.fcs_ok and f.psdu == psdu for f in dec.frames)
        if name == "v2":
            cfo += [c - burst.cfo_hz for c in dec.cfo_log]
    return out, cfo


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snr", type=float, nargs="+", default=[4, 3, 2, 1, 0])
    ap.add_argument("--trials", type=int, default=100)
    ap.add_argument("--length", type=int, default=20, help="PSDU bytes incl. FCS")
    ap.add_argument("--seed", type=int, default=21)
    a = ap.parse_args()
    rng = np.random.default_rng(a.seed)
    print(f"PSDU {a.length} B, {a.trials} trials per point; PER of v1, v2, v2 with detection threshold 12; "
          "|CFO error| of v2's acquisitions")
    print(" SNR dB    v1     v2  v2t12   CFO err median / p90 Hz")
    for snr in a.snr:
        res = [trial(rng, snr, a.length) for _ in range(a.trials)]
        per = {k: 1 - sum(r[0][k] for r in res) / a.trials for k in ("v1", "v2", "v2t12")}
        err = np.abs([e for r in res for e in r[1]]) if any(r[1] for r in res) else np.zeros(1)
        print(f"{snr:7.1f} {per['v1']:6.3f} {per['v2']:6.3f} {per['v2t12']:6.3f}   "
              f"{np.median(err):6.0f} / {np.percentile(err, 90):6.0f}")


if __name__ == "__main__":
    main()
