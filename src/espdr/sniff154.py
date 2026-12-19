"""Fixed-point reference model of the 802.15.4 sniffer firmware (docs/research/PLAN-154-SNIFFER.md, version 1).

Every step uses integer arithmetic exactly as the firmware will (32-bit products and sums, arithmetic right shifts,
no division), so that `firmware/src/sniff154.c` can later be checked against it bit for bit (milestone M1).

Lane stage, per capture unit and without state (both cores in parallel):
    conjugate (raw I+jQ is LO minus RF) -> shift by -fs/4 by global pair index -> 19-tap low-pass, decimate 16 -> 4 Msps
    -> u[g] = z[g] * conj(z[g-2]) (one chip) -> fixed shift, saturation by magnitude to int8
    -> normalised preamble search (symbol 0's 31-value template), one candidate per 64-sample window
Decoder, stateful, fed the units in sequence order (the firmware's commit step):
    SEARCH (confirm zeros, build the reference phasor P) -> SFD (zeros until 7, A) -> PHR -> PSDU -> FCS.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import cmp_to_key

import numpy as np

from . import phy154

# Channel filter: scipy.signal.firls(19, [0, 1.0, 3.0, 8.0] MHz, [1, 1, 0, 0], weight=[1, 10], fs=16 MHz), normalised to
# unity gain at DC, Q15. -0.2 dB at 1 MHz, -2.8 dB at 1.5 MHz, >= 45 dB down from 3 MHz, >= 62 dB from 4 to 6 MHz
# (the neighbouring channel). Padded with a leading zero to 20 taps so that every window starts 4-aligned.
TAPS19 = (-56, -250, -558, -771, -510, 574, 2514, 4860, 6802, 7556,
          6802, 4860, 2514, 574, -510, -771, -558, -250, -56)
TAPS = (0,) + TAPS19
NTAPS = len(TAPS)              # 20: window of pairs m-19 .. m for the output at pair m
FIR_SHIFT = 12                 # z keeps 3 bits more than the raw samples (DC gain 8)
DECIM = 4
U_SHIFT = 15                   # scaling of u: the smallest shift, used for weak signals (see `block_shifts`)
SHIFT_MAX = 24
AGC_HEADROOM = 5               # block shift = bit length of the previous block's power minus this (|u| about 32..64)
U_MAX = 127
CHIP = 2                       # output samples per chip
SYMBOL = 64                    # output samples per symbol
NT = 31                        # template length (transitions 1..31 of a symbol)
THRESH = 16                    # detection: |C|_1 * 32 >= THRESH * S  (S = sum of |u|_1 over the window)
FLOOR = 64                     # detection: S >= FLOOR
GATE = 6                       # pre-detector: a window is searched only if 64 A >= GATE E and A > 0 (see `gate`)
PRE = 192                      # outputs before a unit that its lane recomputes (the gate looks back 128 from a window)
CANDIDATES_MAX = 16            # per unit
CONFIRM = 2                    # symbol-0 correlations in a row before SFD (the SFD state accepts more zeros)
MAX_ZEROS = 10                 # preamble symbols allowed before the SFD
TAIL = 128                     # u samples of the previous unit the decoder keeps
TIMING_RUN = 3                 # consecutive symbols on which a neighbour must win before the timing moves
TIMING_MARGIN = 3              # ... by more than on-time >> 3 (hysteresis: at a quarter-chip offset both phases tie)
P_DECAY = 3                    # P <- P - (P >> 3) + C
BLOCK = 128                    # outputs per power block (512 pairs)


def _templates() -> np.ndarray:
    """T[s][k], k = 0..30 for transitions 1..31 of symbol s (0..7), from the ideal modulator: the sign of
    Im(z(t) conj(z(t - Tc))) at the chip boundaries. Symbols 8..15 are the negation (see `decide`)."""
    out = np.zeros((8, NT), dtype=np.int32)
    for s in range(8):
        chips = phy154.symbols_chips([0, s, 0])
        tk = (32 + np.arange(2, 33)) * phy154.TC          # boundary after transition k (k = 1..31)
        z1 = phy154.modulate(chips, tk, 0.0)
        z0 = phy154.modulate(chips, tk - phy154.TC, 0.0)
        u = z1 * np.conj(z0)
        assert np.allclose(np.abs(u.imag), 1.0) and np.allclose(u.real, 0.0, atol=1e-9)
        out[s] = np.sign(u.imag).astype(np.int32)
    return out


TEMPLATES = _templates()
_OFFSETS = CHIP * (np.arange(NT) + 2)   # u index of transition k (1..31) relative to the symbol start: 2(k+1)


def _asr(x: np.ndarray, n) -> np.ndarray:
    """x / 2^n rounded to nearest (halves up), n a number or an array. Rounding down would turn weak noise into u of
    0 and -1 only, a bias that repeats every symbol and so opens the search's gate everywhere."""
    n = np.asarray(n, dtype=np.int64)
    half = np.where(n > 0, np.left_shift(1, np.maximum(n - 1, 0)), 0)
    return (x + half) >> n


def block_shifts(g: np.ndarray, zi: np.ndarray, zq: np.ndarray, shift: int, agc: bool = True) -> np.ndarray:
    """The shift of u at each output g. With agc, a block of 128 outputs takes max(shift, min(SHIFT_MAX, bit length of
    the previous block's power - AGC_HEADROOM)), the power being (sum of |z|^2) >> 8 over all 128 outputs of that
    block; where the previous block is not complete in g (only in the first unit of a run), it takes shift. Looking
    only backwards keeps u the same in both units that compute a block, and a strong frame does not saturate u
    after its first 32 us, while a weak one right after it is scaled finely again a block later."""
    out = np.full(len(g), shift, dtype=np.int64)
    if not agc or not len(g):
        return out
    b = g // BLOCK
    p = zi.astype(np.int64) ** 2 + zq.astype(np.int64) ** 2
    first = int(g[0])
    for blk in np.unique(b):
        prev = int(blk) - 1
        if prev * BLOCK < first:
            continue
        power = int(p[b == prev].sum()) >> 8
        out[b == blk] = max(shift, min(SHIFT_MAX, power.bit_length() - AGC_HEADROOM))
    return out


def saturate(re: np.ndarray, im: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Halve both components until the larger magnitude fits in +-127 (keeps the angle). Returns re, im and the mask
    of samples that had to be scaled."""
    re, im = re.copy(), im.copy()
    big = np.maximum(np.abs(re), np.abs(im)) > U_MAX
    count = big.copy()
    while big.any():
        re[big] >>= 1
        im[big] >>= 1
        big = np.maximum(np.abs(re), np.abs(im)) > U_MAX
    return re, im, count


@dataclass
class LaneResult:
    sequence: int
    g_first: int                   # global output index of the unit's first u sample
    u_re: np.ndarray               # int8 values, unit's own outputs g_first .. g_first + len - 1
    u_im: np.ndarray
    candidates: list[int]          # symbol start positions g0 (global), ascending
    saturated: int
    candidates_dropped: int
    block_power: dict[int, int] = field(default_factory=dict)   # global block index -> (sum of |z|^2) >> 8 over the unit's own outputs
    sat_blocks: set[int] = field(default_factory=set)            # global block indices with a saturated sample


def front_end(i: np.ndarray, q: np.ndarray, base: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Conjugate, shift by -fs/4 and filter/decimate pairs whose first global index is `base`.
    Returns the global output indices g and z (int32), for every output whose whole window is inside."""
    i = i.astype(np.int64)
    q = -q.astype(np.int64)                               # conjugate: LO minus RF -> RF minus LO
    m = base + np.arange(len(i))
    r = m & 3                                             # multiply by (-j)^m
    xi = np.select([r == 0, r == 1, r == 2, r == 3], [i, q, -i, -q])
    xq = np.select([r == 0, r == 1, r == 2, r == 3], [q, -i, -q, i])
    # outputs at pairs m = 4g + 3, window m-19 .. m (first pair 4-aligned)
    g_lo = -(-(base + NTAPS - 1 - 3) // DECIM)            # smallest g with 4g+3-19 >= base
    g_hi = (base + len(i) - 1 - 3) // DECIM
    if g_hi < g_lo:
        return np.zeros(0, np.int64), np.zeros(0, np.int64), np.zeros(0, np.int64)
    g = np.arange(g_lo, g_hi + 1)
    start = DECIM * g + 3 - (NTAPS - 1) - base
    idx = start[:, None] + np.arange(NTAPS)[None, :]
    h = np.asarray(TAPS, dtype=np.int64)
    acc_i = (xi[idx] * h).sum(axis=1)
    acc_q = (xq[idx] * h).sum(axis=1)
    rnd = 1 << (FIR_SHIFT - 1)
    return g, (acc_i + rnd) >> FIR_SHIFT, (acc_q + rnd) >> FIR_SHIFT


def differential(zi: np.ndarray, zq: np.ndarray, shift) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """u[n] = z[n] conj(z[n-2]) for n >= 2, scaled (shift: a number, or one per u) and saturated."""
    a_i, a_q, b_i, b_q = zi[2:], zq[2:], zi[:-2], zq[:-2]
    re = a_i * b_i + a_q * b_q
    im = a_q * b_i - a_i * b_q
    return saturate(_asr(re, shift), _asr(im, shift))


def correlate(u_re: np.ndarray, u_im: np.ndarray, starts: np.ndarray, template: np.ndarray):
    """C = sum_k T[k] u[start + 2(k+1)] and S = sum_k |Re u| + |Im u| for each start (indices into the arrays)."""
    idx = starts[:, None] + _OFFSETS[None, :]
    ur, ui = u_re[idx], u_im[idx]
    c_re = (ur * template).sum(axis=1)
    c_im = (ui * template).sum(axis=1)
    s = (np.abs(ur) + np.abs(ui)).sum(axis=1)
    return c_re, c_im, s


def gate(u_re: np.ndarray, u_im: np.ndarray, gu0: int, w: int) -> bool:
    """The pre-detector of window w (symbol starts 64w .. 64w + 63): the preamble repeats every symbol, so over the
    u of x = 64w .. 64w + 63, A = sum Re(u[x] conj(u[x - 64])) is close to E / 2, E = sum |u[x]|^2 + |u[x - 64]|^2,
    whatever the carrier offset, while noise and other signals give A near 0. Windows whose x - 64 lie before the first
    u (gu0, only in the first unit of a run) are always searched."""
    lo = SYMBOL * w - SYMBOL - gu0
    if lo < 0:
        return True
    ar, ai = u_re[lo + SYMBOL:lo + 2 * SYMBOL].astype(np.int64), u_im[lo + SYMBOL:lo + 2 * SYMBOL].astype(np.int64)
    br, bi = u_re[lo:lo + SYMBOL].astype(np.int64), u_im[lo:lo + SYMBOL].astype(np.int64)
    a = int((ar * br + ai * bi).sum())
    e = int((ar * ar + ai * ai + br * br + bi * bi).sum())
    return a > 0 and 64 * a >= GATE * e


def lane(unit: phy154.Unit, shift: int = U_SHIFT, thresh: int = THRESH, floor: int = FLOOR, agc: bool = True) -> LaneResult:
    """The lane stage for one capture unit."""
    ui, uq = unit.i[unit.slip:], unit.q[unit.slip:]       # skip the pairs the dump engine wrote twice
    hi = unit.hist_i if unit.hist_i is not None else np.zeros(0, np.int16)
    hq = unit.hist_q if unit.hist_q is not None else np.zeros(0, np.int16)
    base = unit.pair_start - len(hi)
    g, zi, zq = front_end(np.concatenate([hi, ui]), np.concatenate([hq, uq]), base)
    u_re, u_im, sat = differential(zi, zq, block_shifts(g, zi, zq, shift, agc)[2:])
    gu = g[2:]                                            # global index of each u
    # the unit owns the outputs whose last pair (4g + 3) is inside it
    own = (DECIM * gu + 3 >= unit.pair_start) & (DECIM * gu + 3 < unit.pair_start + len(ui))
    if not own.any():
        return LaneResult(unit.sequence, unit.pair_start // DECIM, np.zeros(0, np.int32), np.zeros(0, np.int32), [], 0, 0)
    first, last = np.flatnonzero(own)[[0, -1]]
    g_first, g_last = int(gu[first]), int(gu[last])
    sat_own = sat[first:last + 1]
    saturated = int(sat_own.sum())
    sat_blocks = {int(b) for b in np.unique(gu[first:last + 1][sat_own] // BLOCK)}

    # preamble search over symbol starts whose last needed sample (g0 + 64) is in this unit
    g0 = np.arange(g_first - SYMBOL, g_last - SYMBOL + 1)
    starts = g0 - int(gu[0])
    keep = starts >= 0
    g0, starts = g0[keep], starts[keep]
    c_re, c_im, s = correlate(u_re, u_im, starts, TEMPLATES[0])
    l1 = np.abs(c_re) + np.abs(c_im)
    passing = (l1 * 32 >= thresh * s) & (s >= floor)
    found = []
    window = g0 // SYMBOL
    for w in np.unique(window[passing]):
        if not gate(u_re, u_im, int(gu[0]), int(w)):
            passing &= window != w
    for w in np.unique(window[passing]):
        sel = np.flatnonzero(passing & (window == w))
        best = sel[np.argmax(l1[sel])]
        found.append((int(g0[best]), int(l1[best]), int(s[best])))
    dropped = max(0, len(found) - CANDIDATES_MAX)
    if dropped:
        # keep the strongest by l1/s, compared by cross-multiplication (32-bit in the firmware: both < 2^13)
        order = sorted(range(len(found)), key=cmp_to_key(
            lambda a, b: found[b][1] * found[a][2] - found[a][1] * found[b][2] or found[a][0] - found[b][0]))
        found = [found[k] for k in sorted(order[:CANDIDATES_MAX])]
    candidates = [f[0] for f in found]

    blocks: dict[int, int] = {}
    zi_own, zq_own = zi[2:][first:last + 1], zq[2:][first:last + 1]
    p = zi_own.astype(np.int64) ** 2 + zq_own.astype(np.int64) ** 2
    for b in np.unique(gu[first:last + 1] // BLOCK):
        blocks[int(b)] = int(p[(gu[first:last + 1] // BLOCK) == b].sum()) >> 8
    return LaneResult(unit.sequence, g_first, u_re[first:last + 1].astype(np.int32), u_im[first:last + 1].astype(np.int32),
                      candidates, saturated, dropped, blocks, sat_blocks)


@dataclass
class Frame:
    psdu: bytes
    fcs_ok: bool
    g_sfd_end: int                 # global output index of the end of the SFD (4 Msps)
    p_re: int
    p_im: int
    margin_sum: int                # sum over symbols of (best - second best) |m|, each scaled so that best < 256
    best_sum: int                  # sum of the scaled best |m|: LQI ~ 255 * margin_sum / best_sum (on the host)
    symbols: int
    timing_moves: int
    saturated: bool

    @property
    def pair_index(self) -> int:
        return DECIM * self.g_sfd_end + 3

    @property
    def p16(self) -> tuple[int, int]:
        """P as the record carries it: both components shifted down by the same amount to fit int16."""
        k = max(0, max(abs(self.p_re), abs(self.p_im)).bit_length() - 15)
        return self.p_re >> k, self.p_im >> k


class Decoder:
    """The stateful part, fed lane results in sequence order."""

    def __init__(self, thresh: int = THRESH, floor: int = FLOOR):
        self.thresh, self.floor = thresh, floor
        self.base = 0                       # global index of u_re[0]
        self.u_re = np.zeros(0, np.int64)
        self.u_im = np.zeros(0, np.int64)
        self.pending: list[int] = []
        self.sat_blocks: set[int] = set()
        self.frames: list[Frame] = []
        self.state = "SEARCH"
        self.g0 = 0
        self.resume = -(1 << 62)            # candidates before this are ignored
        self.stats = dict(candidates=0, confirmed=0, sfd=0, frames=0, fcs_fail=0, bad_length=0)
        self._reset_frame()

    def _reset_frame(self):
        self.p = (0, 0)
        self.zeros = 0
        self.nibbles: list[int] = []
        self.length = 0
        self.margin_sum = self.best_sum = self.nsym = 0
        self.early = self.late = 0
        self.moves = 0
        self.sat = False

    # -- data ---------------------------------------------------------------------------------------------------
    def feed(self, r: LaneResult) -> None:
        end = self.base + len(self.u_re)
        if len(self.u_re) and r.g_first != end:
            raise ValueError(f"unit {r.sequence} starts at g={r.g_first}, expected {end}")
        if not len(self.u_re):
            self.base = r.g_first
        self.u_re = np.concatenate([self.u_re, r.u_re.astype(np.int64)])
        self.u_im = np.concatenate([self.u_im, r.u_im.astype(np.int64)])
        self.pending += r.candidates
        self.sat_blocks |= r.sat_blocks
        self.stats["candidates"] += len(r.candidates)
        self._run()
        self._trim(r.g_first)

    def _trim(self, g_unit_first: int) -> None:
        """Keep only TAIL samples before the unit just fed, like the firmware: proves the tail is enough."""
        keep_from = max(self.base, g_unit_first - TAIL)
        if self.state != "SEARCH":
            keep_from = min(keep_from, self.g0 - 1)
            assert self.g0 - 1 >= g_unit_first - TAIL, "decoder fell behind its tail"
        cut = keep_from - self.base
        if cut > 0:
            self.u_re, self.u_im = self.u_re[cut:], self.u_im[cut:]
            self.base = keep_from

    def _have(self, g_last: int) -> bool:
        return g_last < self.base + len(self.u_re)

    def _corr(self, s: int, g0: int):
        k = g0 - self.base
        if k < 0:
            raise AssertionError("access before the kept tail")
        c_re, c_im, sum1 = correlate(self.u_re, self.u_im, np.array([k]), TEMPLATES[s])
        return int(c_re[0]), int(c_im[0]), int(sum1[0])

    def _metrics(self, g0: int):
        """m_s = Re(C_s conj(P)) for s = 0..7 at g0."""
        pr, pi = self.p
        out = []
        for s in range(8):
            cr, ci, _ = self._corr(s, g0)
            m = cr * pr + ci * pi
            assert -(1 << 31) <= m < (1 << 31) and -(1 << 31) <= pr < (1 << 31) and -(1 << 31) <= pi < (1 << 31)
            out.append((m, cr, ci))
        return out

    def _decide(self, g0: int):
        ms = self._metrics(g0)
        mags = [abs(m) for m, _, _ in ms]
        s = int(np.argmax(mags))
        m, cr, ci = ms[s]
        second = sorted(mags)[-2]
        if m < 0:
            return s + 8, (-cr, -ci), mags[s], second
        return s, (cr, ci), mags[s], second

    def _update_p(self, c):
        pr, pi = self.p
        self.p = (pr - (pr >> P_DECAY) + c[0], pi - (pi >> P_DECAY) + c[1])

    def _symbol(self) -> int | None:
        """Decides the symbol at g0 with timing tracking; None if the data is not there yet."""
        if not self._have(self.g0 + SYMBOL + 1):
            return None
        sym, c, best, second = self._decide(self.g0)
        s = sym & 7
        sign = -1 if sym >= 8 else 1
        pr, pi = self.p
        def mag(g):
            cr, ci, _ = self._corr(s, g)
            return sign * (cr * pr + ci * pi)
        on, e, l = best, mag(self.g0 - 1), mag(self.g0 + 1)
        bar = on + (on >> TIMING_MARGIN)
        self.early = self.early + 1 if e > bar else 0
        self.late = self.late + 1 if l > bar else 0
        self._update_p(c)
        k = max(0, best.bit_length() - 8)          # nsau in the firmware: keeps the sums small
        self.margin_sum += (best - second) >> k
        self.best_sum += best >> k
        self.nsym += 1
        if (self.g0 // BLOCK) in self.sat_blocks or ((self.g0 + SYMBOL) // BLOCK) in self.sat_blocks:
            self.sat = True
        step = 0
        if self.early >= TIMING_RUN:
            step, self.early, self.late = -1, 0, 0
        elif self.late >= TIMING_RUN:
            step, self.early, self.late = 1, 0, 0
        self.moves += abs(step)
        self.g0 += SYMBOL + step
        return sym

    # -- state machine ------------------------------------------------------------------------------------------
    def _run(self) -> None:
        while True:
            if self.state == "SEARCH":
                if not self._search():
                    return
            else:
                sym = self._symbol()
                if sym is None:
                    return
                self._step(sym)

    def _search(self) -> bool:
        """Tries the next candidate. Returns False when it has to wait for data or has no candidate."""
        while self.pending and self.pending[0] < max(self.resume, self.base):
            self.pending.pop(0)
        if not self.pending:
            return False
        g = self.pending[0]
        if not self._have(g + SYMBOL * (CONFIRM - 1) + SYMBOL):
            return False
        self.pending.pop(0)
        self._reset_frame()
        p = (0, 0)
        for n in range(CONFIRM):
            cr, ci, s = self._corr(0, g + SYMBOL * n)
            if not ((abs(cr) + abs(ci)) * 32 >= self.thresh * s and s >= self.floor):
                return True
            p = (p[0] - (p[0] >> P_DECAY) + cr, p[1] - (p[1] >> P_DECAY) + ci)
        self.stats["confirmed"] += 1
        self.p = p
        self.zeros = CONFIRM
        self.g0 = g + SYMBOL * CONFIRM
        self.state = "SFD"
        return True

    def _fail(self) -> None:
        self.state = "SEARCH"
        self.resume = self.g0 - SYMBOL // 2

    def _step(self, sym: int) -> None:
        if self.state == "SFD":
            if sym == 0:
                self.zeros += 1
                if self.zeros > MAX_ZEROS:
                    self._fail()
            elif sym == 7:
                self.state = "SFD2"
            else:
                self._fail()
        elif self.state == "SFD2":
            if sym == 0xA:
                self.stats["sfd"] += 1
                self.g_sfd = self.g0
                self.state = "PHR"
                self.nibbles = []
            else:
                self._fail()
        elif self.state == "PHR":
            self.nibbles.append(sym)
            if len(self.nibbles) == 2:
                self.length = (self.nibbles[0] | self.nibbles[1] << 4) & 0x7F
                self.nibbles = []
                if self.length < 5:
                    self.stats["bad_length"] += 1
                    self._fail()
                else:
                    self.state = "PSDU"
        elif self.state == "PSDU":
            self.nibbles.append(sym)
            if len(self.nibbles) == 2 * self.length:
                n = self.nibbles
                psdu = bytes(n[2 * k] | n[2 * k + 1] << 4 for k in range(self.length))
                ok = phy154.fcs_ok(psdu)
                self.stats["frames"] += 1
                self.stats["fcs_fail"] += 0 if ok else 1
                pr, pi = self.p
                self.frames.append(Frame(psdu, ok, self.g_sfd, pr, pi, self.margin_sum, self.best_sum, self.nsym,
                                         self.moves, self.sat))
                self.state = "SEARCH"
                self.resume = self.g0 - SYMBOL // 2


def decode_units(units: list[phy154.Unit], shift: int = U_SHIFT, thresh: int = THRESH, agc: bool = True) -> Decoder:
    dec = Decoder(thresh=thresh)
    for unit in units:
        dec.feed(lane(unit, shift=shift, thresh=thresh, agc=agc))
    return dec
