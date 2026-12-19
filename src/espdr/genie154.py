"""An ideal coherent 802.15.4 receiver for comparison with the sniffer model (`espdr.sniff154`).

It is given the true frame start, carrier offset, phase and sender clock (a "genie"), uses the same front end in
floating point, and decides every symbol by the largest real correlation with the 16 ideal symbol waveforms. No real
receiver does better, so the gap between this and the model is the price of the model's synchronisation and of
differential detection. Not part of the firmware.
"""
from __future__ import annotations

import numpy as np

from . import phy154, sniff154

_DELAY_PAIRS = 9     # the 19 symmetric taps sit at window positions 1..19: centre at m - 9


def decode(i: np.ndarray, q: np.ndarray, burst: phy154.Burst) -> bytes | None:
    """The PSDU as the genie receiver decides it (length taken from the true PSDU), or None on an FCS error."""
    x = i.astype(float) - 1j * q.astype(float)                       # conjugate
    m = np.arange(len(x))
    x = x * np.exp(-0.5j * np.pi * m)                                 # shift by -fs/4
    h = np.asarray(sniff154.TAPS, dtype=float) / 32768.0
    z = np.convolve(x, h[::-1], mode="full")[:len(x)]                 # z[m] = sum h[k] x[m - 19 + k]
    g = np.arange(3, len(x), sniff154.DECIM)
    zg = z[g]
    t = (g - _DELAY_PAIRS) / phy154.FS
    zg = zg * np.exp(-1j * (2 * np.pi * burst.cfo_hz * t + burst.phase))
    tc = phy154.TC / (1 + burst.ppm * 1e-6)
    n_sym = 12 + 2 * len(burst.psdu)
    out = []
    for k in range(n_sym):
        t0 = burst.t_start + 32 * k * tc
        sel = (t >= t0) & (t < t0 + 32 * tc + tc)
        best, best_s = -np.inf, 0
        for s in range(16):
            chips = phy154.symbols_chips([s])
            ref = phy154.modulate(chips, t[sel], t0, burst.ppm)
            val = np.real(np.sum(zg[sel] * np.conj(ref)))
            if val > best:
                best, best_s = val, s
        out.append(best_s)
    nib = out[12:]
    psdu = bytes(nib[2 * j] | nib[2 * j + 1] << 4 for j in range(len(burst.psdu)))
    return psdu if phy154.fcs_ok(psdu) else None
