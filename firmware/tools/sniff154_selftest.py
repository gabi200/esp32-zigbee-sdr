#!/usr/bin/env python3
"""Checks src/sniff154.c on the host against the reference model src/espdr/sniff154.py, bit for bit (milestone M1).

For every case the same raw stream and the same cut into units (lengths, slips) go through the C code (four
emulated capture banks, tools/sniff154_selftest.c) and through the model. Compared: every lane result (u, candidates,
saturation, block power) and every decoded frame with all its fields, plus the decoder's counters. Positions are
compared modulo 2^30, as the firmware counts them; one case runs across the wrap of the pair index at 2^32.

Needs gcc. On Windows the MSYS2 gcc is used through its login shell if plain gcc cannot build.
"""
import os
import shutil
import subprocess
import sys
import tempfile

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))
sys.path.insert(0, HERE)
from espdr import phy154 as P  # noqa: E402
from espdr import sniff154 as S  # noqa: E402
import sniff154_tables  # noqa: E402

GMASK = (1 << 30) - 1
MSYS_BASH = r"C:\msys64\usr\bin\bash.exe"


def _posix(path):
    p = os.path.abspath(path).replace("\\", "/")
    return "/" + p[0].lower() + p[2:] if len(p) > 1 and p[1] == ":" else p


def build():
    exe = os.path.join(tempfile.gettempdir(), "sniff154_selftest.exe" if os.name == "nt" else "sniff154_selftest")
    srcs = [os.path.join(HERE, "sniff154_selftest.c"), os.path.join(HERE, "..", "src", "sniff154.c"),
            os.path.join(HERE, "..", "src", "sniff_bench.c")]
    flags = ["-O2", "-Wall", "-Wextra", "-Werror", "-o"]
    try:
        subprocess.check_call(["gcc"] + flags + [exe] + srcs, stderr=subprocess.DEVNULL)
        return exe, None
    except (subprocess.CalledProcessError, FileNotFoundError):
        if os.name != "nt" or not os.path.exists(MSYS_BASH):
            raise
    cmd = "gcc " + " ".join(flags) + " " + " ".join(_posix(p) for p in [exe] + srcs)
    subprocess.check_call([MSYS_BASH, "-lc", cmd])
    env = dict(os.environ, PATH=os.path.dirname(MSYS_BASH) + os.pathsep + os.environ.get("PATH", ""))
    return exe, env


def pack(i, q):
    return ((i.astype(np.int32) & 0x3FF) | ((q.astype(np.int32) & 0x3FF) << 10)).astype(np.uint32)


def schedule(units):
    return [(len(u.i) - u.slip, u.slip) for u in units]


def run_c(exe, env, i, q, units, pair_start0, cfg, agc=True):
    with tempfile.TemporaryDirectory() as d:
        fin, fsch, fout, fu = (os.path.join(d, n) for n in ("in.u32", "sch.txt", "out.txt", "u.bin"))
        pack(i, q).tofile(fin)
        with open(fsch, "w") as f:
            for n, k in schedule(units):
                f.write(f"{n} {k}\n")
        rc = subprocess.call([exe, fin, fsch, fout, fu, str(pair_start0 & 0xFFFFFFFF)] + [str(v) for v in cfg]
                             + [str(int(not agc))], env=env)
        lines = open(fout).read().split("\n")
        ubytes = np.fromfile(fu, dtype=np.int8)
    if rc:
        raise RuntimeError("C harness failed: " + " | ".join(l for l in lines if l.startswith("E")))
    lanes, frames, stats, pos = [], [], None, 0
    for line in lines:
        f = line.split()
        if not f:
            continue
        if f[0] == "L":
            n = int(f[3])
            lanes.append(dict(g_first=int(f[2]), n=n, ncand=int(f[4]), dropped=int(f[5]), saturated=int(f[6]),
                              block_first=int(f[7]), nblocks=int(f[8]), sat=int(f[9], 16),
                              cand=[int(x[1:]) for x in f[10:] if x[0] == "c"],
                              power=[int(x[1:]) for x in f[10:] if x[0] == "p"],
                              u_re=ubytes[pos:pos + n], u_im=ubytes[pos + n:pos + 2 * n]))
            pos += 2 * n
        elif f[0] == "F":
            frames.append(dict(length=int(f[1]), fcs_ok=bool(int(f[2])), g_sfd=int(f[3]), p_re=int(f[4]), p_im=int(f[5]),
                               margin=int(f[6]), best=int(f[7]), symbols=int(f[8]), moves=int(f[9]), sat=bool(int(f[10])),
                               psdu=bytes.fromhex(f[11])))
        elif f[0] == "S":
            stats = [int(x) for x in f[1:]]
    return lanes, frames, stats


def compare(name, exe, env, i, q, units, pair_start0, cfg=(S.U_SHIFT, S.THRESH, S.FLOOR), agc=True):
    lanes_c, frames_c, stats_c = run_c(exe, env, i, q, units, pair_start0, cfg, agc)
    errors = []
    dec = S.Decoder(thresh=cfg[1], floor=cfg[2])
    if len(lanes_c) != len(units):
        errors.append(f"{len(lanes_c)} lane results from C, {len(units)} units")
    for u, c in zip(units, lanes_c):
        m = S.lane(u, shift=cfg[0], thresh=cfg[1], floor=cfg[2], agc=agc)
        dec.feed(m)
        blocks = sorted(m.block_power)
        sat = sum(1 << (b - blocks[0]) for b in m.sat_blocks) if blocks else 0
        checks = [
            ("g_first", m.g_first & GMASK, c["g_first"]), ("n", len(m.u_re), c["n"]),
            ("candidates", [g & GMASK for g in m.candidates], c["cand"]), ("dropped", m.candidates_dropped, c["dropped"]),
            ("saturated", m.saturated, c["saturated"]),
            ("block_first", (blocks[0] & (GMASK // S.BLOCK)) if blocks else None, c["block_first"] if blocks else None),
            ("power", [m.block_power[b] for b in blocks], c["power"]), ("sat_blocks", sat, c["sat"]),
        ]
        for what, a, b in checks:
            if a != b:
                errors.append(f"unit {u.sequence} {what}: model {a}, C {b}")
        if len(m.u_re) == c["n"] and not ((m.u_re == c["u_re"]).all() and (m.u_im == c["u_im"]).all()):
            k = int(np.flatnonzero((m.u_re != c["u_re"]) | (m.u_im != c["u_im"]))[0])
            errors.append(f"unit {u.sequence} u differs first at {k}")
    st = dec.stats
    stats_m = [st["candidates"], st["confirmed"], st["sfd"], st["frames"], st["fcs_fail"], st["bad_length"]]
    if stats_m != stats_c:
        errors.append(f"stats: model {stats_m}, C {stats_c}")
    if len(dec.frames) != len(frames_c):
        errors.append(f"frames: model {len(dec.frames)}, C {len(frames_c)}")
    for fm, fc in zip(dec.frames, frames_c):
        mine = dict(length=len(fm.psdu), fcs_ok=fm.fcs_ok, g_sfd=fm.g_sfd_end & GMASK, p_re=fm.p_re, p_im=fm.p_im,
                    margin=fm.margin_sum, best=fm.best_sum, symbols=fm.symbols, moves=fm.timing_moves, sat=fm.saturated,
                    psdu=fm.psdu)
        for k in mine:
            if mine[k] != fc[k]:
                errors.append(f"frame at g={fm.g_sfd_end}: {k} model {mine[k]}, C {fc[k]}")
    good = sum(f.fcs_ok for f in dec.frames)
    print(f"{'ok  ' if not errors else 'FAIL'} {name}: {len(units)} units, {stats_m[0]} candidates, "
          f"{len(dec.frames)} frames ({good} FCS ok)")
    for e in errors[:10]:
        print("     ", e)
    return not errors


def check_bench_signal(exe, env):
    """The on-chip test signal (src/sniff_bench.c) must equal the reference transmitter's, and decode."""
    n = 3 * 16000
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "gen.u32")
        subprocess.check_call([exe, "gen", f], env=env)
        words = np.fromfile(f, dtype=np.uint32)
    k = np.arange(78)
    psdu = P.with_fcs(bytes(((k * 37 + 11) & 255).astype(np.uint8)))
    i, q = P.raw_stream(n, [P.Burst(psdu, 1000 / P.FS)])
    same = (words[:n] == pack(i, q)).all()
    print(f"{'ok  ' if same else 'FAIL'} on-chip test frame equals the reference transmitter's")
    wi = ((words[:n] & 0x3FF).astype(np.int32) ^ 0x200) - 0x200
    wq = (((words[:n] >> 10) & 0x3FF).astype(np.int32) ^ 0x200) - 0x200
    units = P.split_units(wi.astype(np.int16), wq.astype(np.int16), lengths=[16000, 16000, 16000])
    ok = compare("on-chip test frame through C and model", exe, env, wi, wq, units, 0)
    dec = S.decode_units(units)
    found = [f for f in dec.frames if f.fcs_ok and f.psdu == psdu]
    print(f"{'ok  ' if found else 'FAIL'} the model decodes the test frame")
    # the strong noise that follows, as SN_BENCH_VERIFY also runs it: at the default scaling, and at u_shift 11 where
    # most of it saturates (the on-chip comparison of the SIMD saturation relies on that)
    ni = ((words[n:] & 0x3FF).astype(np.int32) ^ 0x200) - 0x200
    nq = (((words[n:] >> 10) & 0x3FF).astype(np.int32) ^ 0x200) - 0x200
    nunits = P.split_units(ni.astype(np.int16), nq.astype(np.int16), lengths=[16000, 16000, 16000])
    ok &= compare("on-chip test noise", exe, env, ni, nq, nunits, 0)
    ok &= compare("on-chip test noise, fixed u_shift 11", exe, env, ni, nq, nunits, 0, (11, S.THRESH, S.FLOOR), agc=False)
    sat = sum(S.lane(u, shift=11, agc=False).saturated for u in nunits[1:])
    heavy = sat > len(nunits[1:]) * 16000 // 4 // 2
    print(f"{'ok  ' if heavy else 'FAIL'} at u_shift 11 the test noise saturates: {sat} outputs in 2 units")
    return bool(same and ok and found and heavy)


def stream(bursts, ms, **kw):
    return P.raw_stream(int(ms * 1e-3 * P.FS), bursts, **kw)


def main():
    rendered = sniff154_tables.render()
    with open(sniff154_tables.OUT, newline="") as f:
        if f.read() != rendered:
            print("FAIL src/sniff154_tables.h is out of date: run tools/sniff154_tables.py")
            return 1
    exe, env = build()
    rng = np.random.default_rng(1)
    ok = True

    def frame(n, seed):
        r = np.random.default_rng(seed)
        return P.with_fcs(bytes(r.integers(0, 256, n - 2, dtype=np.uint8)))

    # clean frames with offsets, random cuts
    bursts = [P.Burst(frame(40, 1), 0.3e-3, cfo_hz=120e3, ppm=40, phase=1.0),
              P.Burst(frame(127, 2), 2.0e-3, cfo_hz=-90e3, ppm=-45, phase=2.5),
              P.Burst(frame(5, 3), 7.0e-3, cfo_hz=10e3)]
    i, q = stream(bursts, 8.5)
    ok &= compare("clean, three frames", exe, env, i, q, P.split_units(i, q, seed=2), 0)
    # every phase of the pair index, slips, and the wrap at 2^32 inside the run
    for start0 in (1, 2, 3, 4 * 1000 + 2):
        ok &= compare(f"start at pair {start0}, slips", exe, env, i, q,
                      P.split_units(i, q, seed=3, slips={1: 8, 3: 2, 5: 5}, pair_start0=start0), start0)
    wrap0 = (1 << 32) - 3 * 16000 - 5
    ok &= compare("across the 2^32 wrap", exe, env, i, q, P.split_units(i, q, seed=4, pair_start0=wrap0), wrap0)
    # low SNR: many candidates, failing confirmations, FCS errors
    for snr, seed in ((3, 5), (2, 6), (4, 7)):
        bs = [P.Burst(frame(30, 10 + seed), 0.4e-3 + rng.uniform(0, 5e-7), cfo_hz=rng.uniform(-15e4, 15e4),
                      ppm=rng.uniform(-50, 50), phase=rng.uniform(0, 6.3)) for _ in range(1)]
        bs.append(P.Burst(frame(60, 20 + seed), 2.5e-3, cfo_hz=rng.uniform(-15e4, 15e4), phase=rng.uniform(0, 6.3)))
        i2, q2 = stream(bs, 5.5, snr_db=snr, seed=seed)
        ok &= compare(f"SNR {snr} dB", exe, env, i2, q2, P.split_units(i2, q2, seed=seed), 0)
    # noise alone (candidate cap), and a strong frame (saturation) at another shift
    i3, q3 = stream([], 20, noise_rms=60.0, seed=8)
    ok &= compare("noise alone, shift 12", exe, env, i3, q3, P.split_units(i3, q3, seed=9), 0, (12, S.THRESH, S.FLOOR))
    i4, q4 = stream([P.Burst(frame(50, 30), 0.3e-3, amplitude=450, cfo_hz=90e3)], 3)
    ok &= compare("strong frame, shift 12", exe, env, i4, q4, P.split_units(i4, q4, seed=10), 0, (12, S.THRESH, S.FLOOR))
    ok &= compare("strong frame, fixed shift 12", exe, env, i4, q4, P.split_units(i4, q4, seed=10), 0,
                  (12, S.THRESH, S.FLOOR), agc=False)
    near, far = P.with_fcs(bytes(range(38))), P.with_fcs(bytes(range(3)))
    t1 = 0.3e-3 + P.frame_duration(40) + 0.2e-3
    i6, q6 = stream([P.Burst(near, 0.3e-3, amplitude=450, cfo_hz=40e3), P.Burst(far, t1, amplitude=60, cfo_hz=-30e3)],
                    4, noise_rms=3, seed=11)
    ok &= compare("near frame, then a weak one 0.2 ms later", exe, env, i6, q6, P.split_units(i6, q6, seed=12), 0)
    # header across a join at several offsets
    for k in range(0, 12, 3):
        t0 = 16000 / P.FS - 30e-6 - k * 17e-6
        i5, q5 = stream([P.Burst(frame(12, 40 + k), t0, phase=0.7)], 2.2)
        ok &= compare(f"header across a join ({k})", exe, env, i5, q5,
                      P.split_units(i5, q5, lengths=[16000, 16000, 16000]), 0)
    ok &= check_bench_signal(exe, env)
    print("all identical" if ok else "DIFFERENCES FOUND")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
