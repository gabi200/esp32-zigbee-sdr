"""The 802.15.4 PHY generator and the fixed-point sniffer model (milestone M0 of docs/research/PLAN-154-SNIFFER.md)."""
import numpy as np
import pytest

from espdr import phy154 as P
from espdr import sniff154 as S


def frame(n_bytes=20, seed=0):
    rng = np.random.default_rng(seed)
    return P.with_fcs(bytes(rng.integers(0, 256, n_bytes - 2, dtype=np.uint8)))


def decode(i, q, **kw):
    split = {k: kw.pop(k) for k in ("seed", "slips", "lengths") if k in kw}
    return S.decode_units(P.split_units(i, q, **split), **kw)


def received(dec, psdu):
    return [f for f in dec.frames if f.fcs_ok and f.psdu == psdu]


# -- PHY -------------------------------------------------------------------------------------------------------------

def test_chip_table_matches_the_standard():
    assert "".join(map(str, P.CHIPS[0])) == "11011001110000110101001000101110"
    assert "".join(map(str, P.CHIPS[1])) == "11101101100111000011010100100010"
    assert "".join(map(str, P.CHIPS[8])) == "10001100100101100000011101111011"
    assert "".join(map(str, P.CHIPS[15])) == "11001001011000000111011110111000"


def test_crc_and_frame_layout():
    assert P.crc16(b"123456789") == 0x2189            # CRC-16/KERMIT check value
    psdu = P.with_fcs(b"\x02\x00\x2a")                  # an ACK
    assert P.fcs_ok(psdu) and not P.fcs_ok(psdu[:-1] + bytes([psdu[-1] ^ 1]))
    sym = P.frame_symbols(psdu)
    assert sym[:8] == [0] * 8 and sym[8:10] == [7, 0xA] and sym[10:12] == [5, 0]
    assert len(sym) == 12 + 2 * len(psdu)


def test_templates_symmetries():
    t = S.TEMPLATES
    assert (t[0] > 0).sum() == 17 and (t[0] < 0).sum() == 14        # symbol 0 is not balanced
    # symbols 8..15 are the negation of 0..7 in the differential domain (checked against the modulator)
    for s in range(8):
        chips = P.symbols_chips([0, s + 8, 0])
        tk = (32 + np.arange(2, 33)) * P.TC
        u = P.modulate(chips, tk, 0.0) * np.conj(P.modulate(chips, tk - P.TC, 0.0))
        assert (np.sign(u.imag).astype(int) == -t[s]).all()


# -- the model -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("cfo", [-150e3, 0.0, 150e3])
@pytest.mark.parametrize("ppm", [-50.0, 50.0])
@pytest.mark.parametrize("offset", [0.0, 0.25e-6])
def test_clean_frame_survives_offsets(cfo, ppm, offset):
    psdu = frame(60, seed=1)
    burst = P.Burst(psdu, 0.3e-3 + offset, cfo_hz=cfo, ppm=ppm, phase=2.0)
    i, q = P.raw_stream(int(3e-3 * P.FS), [burst])
    dec = decode(i, q, seed=3)
    assert len(received(dec, psdu)) == 1
    assert dec.frames[0].timing_moves <= 2


def test_longest_frame_spans_five_units():
    psdu = frame(127, seed=2)
    i, q = P.raw_stream(int(5.2e-3 * P.FS), [P.Burst(psdu, 0.5e-3, cfo_hz=-80e3, ppm=-40)])
    dec = decode(i, q, seed=4)
    assert len(received(dec, psdu)) == 1


@pytest.mark.parametrize("k", range(12))
def test_header_at_every_offset_across_a_join(k):
    # the unit boundary at pair 16000 falls at 12 positions over the preamble, SFD and PHR (192 us) and just after
    psdu = frame(12, seed=5)
    t0 = 16000 / P.FS - 30e-6 - k * 17e-6
    i, q = P.raw_stream(int(2.2e-3 * P.FS), [P.Burst(psdu, t0, phase=0.7)])
    dec = decode(i, q, lengths=[16000, 16000, 16000])
    assert len(received(dec, psdu)) == 1


def test_slips_inside_a_frame_are_skipped():
    psdu = frame(100, seed=6)
    i, q = P.raw_stream(int(5e-3 * P.FS), [P.Burst(psdu, 0.4e-3, cfo_hz=30e3)])
    dec = decode(i, q, lengths=[15500, 15800, 16100, 16288, 15360], slips={1: 8, 2: 3, 3: 5})
    assert len(received(dec, psdu)) == 1


def test_lane_output_does_not_depend_on_the_cut():
    psdu = frame(40, seed=7)
    i, q = P.raw_stream(int(3e-3 * P.FS), [P.Burst(psdu, 0.2e-3)], snr_db=10, seed=8)
    whole = S.lane(P.split_units(i, q, lengths=[len(i)])[0])
    parts = [S.lane(u) for u in P.split_units(i, q, seed=9, slips={1: 4})]
    u_re = np.concatenate([p.u_re for p in parts])
    u_im = np.concatenate([p.u_im for p in parts])
    assert parts[0].g_first == whole.g_first
    assert (u_re == whole.u_re).all() and (u_im == whole.u_im).all()
    for a, b in zip(parts, parts[1:]):
        assert b.g_first == a.g_first + len(a.u_re)


def test_two_frames_back_to_back():
    a, b = frame(30, seed=10), frame(50, seed=11)
    ta = 0.2e-3
    tb = ta + P.frame_duration(len(a)) + 192e-6              # turnaround-sized gap
    i, q = P.raw_stream(int(3.5e-3 * P.FS), [P.Burst(a, ta, cfo_hz=10e3), P.Burst(b, tb, cfo_hz=-20e3)])
    dec = decode(i, q, seed=12)
    assert len(received(dec, a)) == 1 and len(received(dec, b)) == 1


def test_noise_alone_gives_no_frame_and_respects_the_candidate_cap():
    i, q = P.raw_stream(int(50e-3 * P.FS), [], noise_rms=60.0, seed=13)
    units = P.split_units(i, q, seed=14)
    lanes = [S.lane(u, shift=12) for u in units]
    assert all(len(r.candidates) <= S.CANDIDATES_MAX for r in lanes)
    dec = S.Decoder()
    for r in lanes:
        dec.feed(r)
    assert not [f for f in dec.frames if f.fcs_ok]


def test_strong_interference_does_not_crowd_out_a_later_preamble():
    psdu = frame(12, seed=15)
    n = int(2e-3 * P.FS)
    i, q = P.raw_stream(n, [P.Burst(psdu, 0.75e-3, amplitude=60)], noise_rms=8.0, seed=16)
    rng = np.random.default_rng(17)
    burst = slice(0, int(0.7e-3 * P.FS))                     # a strong wideband burst in the same unit, before it
    i[burst] = np.clip(i[burst] + rng.normal(0, 150, burst.stop), -511, 511).astype(np.int16)
    q[burst] = np.clip(q[burst] + rng.normal(0, 150, burst.stop), -511, 511).astype(np.int16)
    dec = decode(i, q, lengths=[16288, 16288], shift=12)
    assert len(received(dec, psdu)) == 1


def test_strong_frame_saturates_but_decodes():
    psdu = frame(20, seed=18)
    i, q = P.raw_stream(int(2e-3 * P.FS), [P.Burst(psdu, 0.3e-3, amplitude=450, cfo_hz=90e3)])
    dec = decode(i, q, seed=19, shift=12, agc=False)
    got = received(dec, psdu)
    assert len(got) == 1 and got[0].saturated


def test_adaptive_scaling_keeps_a_strong_frame_and_a_weak_one_right_after_it():
    # a near device's data frame and, 0.2 ms after it, a far device's ack: the shift follows the power block by block
    strong, weak = frame(40, seed=30), frame(5, seed=31)
    t1 = 0.3e-3 + P.frame_duration(40) + 0.2e-3
    i, q = P.raw_stream(int(4e-3 * P.FS), [P.Burst(strong, 0.3e-3, amplitude=450, cfo_hz=40e3),
                                            P.Burst(weak, t1, amplitude=60, cfo_hz=-30e3)], noise_rms=3, seed=5)
    dec = decode(i, q, seed=32)
    s, w = received(dec, strong), received(dec, weak)
    assert len(s) == 1 and len(w) == 1


def test_carrier_offset_from_p():
    # the angle of P is pi/2 + 2 pi cfo Tc (one chip of rotation): the host recovers the offset from it
    for cfo in (-120e3, 40e3):
        psdu = frame(10, seed=20)
        i, q = P.raw_stream(int(1.5e-3 * P.FS), [P.Burst(psdu, 0.3e-3, cfo_hz=cfo)])
        f = received(decode(i, q, seed=21), psdu)[0]
        est = (np.angle(complex(f.p_re, f.p_im)) - np.pi / 2) / (2 * np.pi * P.TC)
        assert abs(est - cfo) < 10e3


def test_moderate_snr_decodes():
    rng = np.random.default_rng(22)
    ok = 0
    for t in range(12):
        psdu = frame(20, seed=100 + t)
        burst = P.Burst(psdu, 0.2e-3 + rng.uniform(0, 5e-7), cfo_hz=rng.uniform(-15e4, 15e4),
                        ppm=rng.uniform(-50, 50), phase=rng.uniform(0, 6.3))
        i, q = P.raw_stream(int(1.6e-3 * P.FS), [burst], snr_db=7, seed=200 + t)
        ok += len(received(decode(i, q, seed=t), psdu)) == 1
    assert ok == 12
