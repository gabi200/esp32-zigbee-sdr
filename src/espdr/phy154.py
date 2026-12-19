"""IEEE 802.15.4 2.4 GHz PHY (O-QPSK, half-sine, 2 Mchip/s) as the ESP32-S3 radio would deliver it.

Reference transmitter and channel for the sniffer model (`espdr.sniff154`) and its tests: frame building, the chip
table, the modulator (in continuous time, so a sender clock error is exact), impairments, the radio's raw sample
convention (I + jQ is LO minus RF, 10-bit signed, LO 4 MHz below the channel) and the split into capture units.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

FS = 16e6                 # raw sample rate of the radio
CHIP_RATE = 2e6
TC = 1.0 / CHIP_RATE      # chip period
IF_HZ = 4e6               # the channel sits this far above the LO
RAW_MAX = 511             # 10-bit signed
LINK_MIN_PAIRS = 15360    # protocol/link.h
LINK_MAX_PAIRS = 16288

# Symbol 0, chips c0..c31 (IEEE 802.15.4, 2450 MHz O-QPSK PHY).
_SYMBOL0 = "11011001110000110101001000101110"


def _chip_table() -> np.ndarray:
    s0 = np.array([int(c) for c in _SYMBOL0], dtype=np.uint8)
    table = np.zeros((16, 32), dtype=np.uint8)
    for k in range(8):
        table[k] = np.roll(s0, 4 * k)             # symbols 1..7: 4-chip cyclic shifts of symbol 0
    odd = np.arange(32) % 2 == 1
    for k in range(8):
        table[k + 8] = table[k] ^ odd             # symbols 8..15: odd (Q) chips inverted
    return table


CHIPS = _chip_table()


def crc16(data: bytes) -> int:
    """The 802.15.4 FCS: ITU-T CRC-16, polynomial x^16 + x^12 + x^5 + 1, LSB first, initial value 0."""
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc


def with_fcs(mpdu: bytes) -> bytes:
    crc = crc16(mpdu)
    return bytes(mpdu) + bytes([crc & 0xFF, crc >> 8])


def fcs_ok(psdu: bytes) -> bool:
    return len(psdu) >= 2 and crc16(psdu[:-2]) == psdu[-2] | psdu[-1] << 8


def byte_symbols(data: bytes) -> list[int]:
    out = []
    for byte in data:
        out += [byte & 0xF, byte >> 4]            # low nibble first
    return out


def frame_symbols(psdu: bytes) -> list[int]:
    """Preamble (8 zero symbols), SFD 0xA7, PHR (length), PSDU (FCS included)."""
    if not 1 <= len(psdu) <= 127:
        raise ValueError("PSDU length must be 1..127")
    return byte_symbols(bytes(4)) + byte_symbols(bytes([0xA7, len(psdu)])) + byte_symbols(psdu)


def symbols_chips(symbols: list[int]) -> np.ndarray:
    return CHIPS[np.asarray(symbols, dtype=int)].reshape(-1)


def modulate(chips: np.ndarray, t: np.ndarray, t_start: float, ppm: float = 0.0) -> np.ndarray:
    """Complex baseband of the chips at the times `t` (seconds), the first chip starting at `t_start`.

    Even chips are half-sine pulses of two chip periods on I, odd chips the same on Q, delayed by one chip.
    `ppm` is the sender's chip clock error. Zero outside the frame.
    """
    tc = TC / (1.0 + ppm * 1e-6)
    a = 2.0 * chips.astype(float) - 1.0
    ai, aq = a[0::2], a[1::2]
    tau = t - t_start
    out = np.zeros(t.shape, dtype=complex)
    for amp, offset, part in ((ai, 0.0, 1.0), (aq, tc, 1j)):
        x = tau - offset
        k = np.floor(x / (2 * tc)).astype(np.int64)
        ok = (k >= 0) & (k < len(amp))
        phase = (x[ok] - 2 * tc * k[ok]) / (2 * tc)
        out[ok] += part * amp[k[ok]] * np.sin(np.pi * phase)
    return out


def frame_duration(psdu_len: int, ppm: float = 0.0) -> float:
    symbols = 12 + 2 * psdu_len
    return (32 * symbols + 1) * TC / (1.0 + ppm * 1e-6)


@dataclass
class Burst:
    psdu: bytes
    t_start: float            # seconds from the first raw sample
    amplitude: float = 180.0  # peak of I or Q in raw counts
    cfo_hz: float = 0.0       # total carrier offset (sender and our crystal)
    ppm: float = 0.0          # sender chip clock against our sample clock
    phase: float = 0.0


def raw_stream(n_pairs: int, bursts: list[Burst], *, snr_db: float | None = None, noise_rms: float | None = None,
               dc: complex = 0.0, spur_amp: float = 0.0, spur_offset_hz: float = 0.0,
               seed: int = 0) -> tuple[np.ndarray, np.ndarray]:
    """The radio's raw I/Q (int16 arrays holding 10-bit values) for `n_pairs` samples at 16 Msps.

    snr_db: signal power over noise power in 2 MHz, from the first burst's amplitude (or give noise_rms per component
    at 16 Msps directly). The radio delivers LO minus RF with the channel 4 MHz above the LO, so the channel appears at
    -4 MHz in the raw stream. A spur (channel 18) is a line at the channel centre plus `spur_offset_hz`.
    """
    rng = np.random.default_rng(seed)
    t = np.arange(n_pairs) / FS
    x = np.zeros(n_pairs, dtype=complex)
    for b in bursts:
        chips = symbols_chips(frame_symbols(b.psdu))
        s = modulate(chips, t, b.t_start, b.ppm)
        x += b.amplitude * s * np.exp(1j * (2 * np.pi * b.cfo_hz * t + b.phase))
    if spur_amp:
        x += spur_amp * np.exp(2j * np.pi * spur_offset_hz * t)
    x = x * np.exp(2j * np.pi * IF_HZ * t)          # channel at +4 MHz from the LO (RF minus LO)
    raw = np.conj(x) + dc                            # the radio: LO minus RF
    if snr_db is not None and bursts:
        ps = bursts[0].amplitude ** 2                # |s|^2 of half-sine O-QPSK is A^2 (constant envelope)
        n0 = ps / 10 ** (snr_db / 10) / 2e6          # noise density
        noise_rms = np.sqrt(n0 * FS / 2)
    if noise_rms:
        raw = raw + noise_rms * (rng.standard_normal(n_pairs) + 1j * rng.standard_normal(n_pairs))
    i = np.clip(np.round(raw.real), -RAW_MAX, RAW_MAX).astype(np.int16)
    q = np.clip(np.round(raw.imag), -RAW_MAX, RAW_MAX).astype(np.int16)
    return i, q


@dataclass
class Unit:
    """One capture unit as a lane sees it."""
    sequence: int
    pair_start: int           # global index of the first pair after the slip
    i: np.ndarray             # the bank's pairs, including `slip` duplicated pairs at the front
    q: np.ndarray
    slip: int = 0
    hist_i: np.ndarray | None = None   # pairs before pair_start (what the lane re-reads from the previous bank)
    hist_q: np.ndarray | None = None


def split_units(i: np.ndarray, q: np.ndarray, *, seed: int = 0, slips: dict[int, int] | None = None,
                history: int = 2048, lengths: list[int] | None = None, pair_start0: int = 0) -> list[Unit]:
    """Cuts a continuous raw stream into capture units of random length (15360..16288 pairs).

    slips maps a unit's sequence number to a slip of 1..8 pairs: that unit then starts with the last pairs of the
    previous unit again, as the dump engine does when it writes a burst twice.
    """
    rng = np.random.default_rng(seed)
    slips = slips or {}
    units, start, seq = [], 0, 0
    while start < len(i):
        n = lengths[seq] if lengths and seq < len(lengths) else int(rng.integers(LINK_MIN_PAIRS, LINK_MAX_PAIRS + 1))
        n = min(n, len(i) - start)
        k = slips.get(seq, 0) if seq else 0
        lo = max(0, start - history)
        units.append(Unit(seq, pair_start0 + start, i[start - k:start + n], q[start - k:start + n], k,
                          i[lo:start], q[lo:start]))
        start += n
        seq += 1
    return units
