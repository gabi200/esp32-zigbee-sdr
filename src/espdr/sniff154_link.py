"""espdr-154: a receive-only IEEE 802.15.4 sniffer (Zigbee, Thread, 2.4 GHz O-QPSK) on an ESP32-S3.

The firmware (make -C firmware SNIFF154=1 BUILD=build-154) filters, detects and decodes on the chip and sends one
record per frame over the native USB port (firmware/protocol/sniff154_link.h). This tool loads that firmware into
the board's RAM if it is not running, tunes the radio 4 MHz below the channel's centre and writes the frames to a
pcap file that Wireshark reads, or lists them.

  espdr-154 -c 15 -w zigbee.pcap               channel 15 until Ctrl-C, into a pcap (IEEE 802.15.4 with FCS)
  espdr-154 -c 25 --seconds 60 --tap -w t.pcap  60 s, pcap with the TAP header (channel, RSSI, LQI per frame)
  espdr-154 -c 20                              list the frames on the terminal
  espdr-154 --hop --seconds 64                 visit every channel, 1 s at a time, and say which ones carry frames
  espdr-154 -c 20 --tap -w - | wireshark -k -i -   live in Wireshark from a shell (Linux, macOS)
  espdr-154 extcap-install                     the board as a capture interface in Wireshark (any system; see docs/zigbee.md)
  espdr-154 dspbench                           time the on-chip DSP on a built-in test frame (no radio)
  espdr-154 selftest                           check the record parser and pcap writer (no hardware)

Receive only: the firmware has no transmit code at all.
"""
import argparse
import signal
import struct
import sys
import time

from . import __version__, board, nb

# --- protocol constants (firmware/protocol/sniff154_link.h) ----------------------------------------------------------------
SN_SET_CHANNEL, SN_SET_SHIFT, SN_SET_THRESH, SN_DSPBENCH = 34, 35, 36, 37
SN_SHIFT_FIXED = 0x100
SN_BENCH_LANE, SN_BENCH_DECODER, SN_BENCH_FRAMES, SN_BENCH_CANDIDATES, SN_BENCH_VERIFY = 0, 1, 2, 3, 4
SN_BENCH_LANE_NOISE, SN_BENCH_DECODER_NOISE, SN_BENCH_CORE1 = 5, 6, 0x100
SN_STAT_CANDIDATES, SN_STAT_CONFIRMED, SN_STAT_SFD, SN_STAT_FRAMES, SN_STAT_FCS_FAIL = 35, 36, 37, 38, 39
SN_STAT_DROPPED, SN_STAT_ERRORS, SN_STAT_COMMIT_MAX, SN_STAT_FRAMES_LOST = 40, 41, 42, 43
SN_STAT_LANE_MAX0, SN_STAT_LANE_MAX1, SN_STAT_WAIT_MAX0, SN_STAT_WAIT_MAX1, SN_STAT_WINDOWS_CUT = 44, 45, 46, 47, 48
MAGIC0, MAGIC_FRAME, MAGIC_STATUS = 0xE5, 0x54, 0x53
HEADER = 24
FLAG_FCS_OK, FLAG_SATURATED = 256, 1024
PAIR_RATE = 16e6            # pair index: 62.5 ns
LANE_BUDGET = 455_000       # cycles per unit and lane (docs/research/PLAN-154-SNIFFER.md, "Budgets")
LINKTYPE_IEEE802_15_4_WITHFCS, LINKTYPE_IEEE802_15_4_TAP = 195, 283


def channel_centre(ch):
    """Centre frequency of 2.4 GHz channel 11..26, Hz."""
    if not 11 <= ch <= 26:
        raise ValueError("2.4 GHz channels are 11 .. 26")
    return 2405e6 + 5e6 * (ch - 11)


def channel_lo(ch):
    """The LO for channel ch: the channel sits at +4 MHz (fs / 4) in the capture."""
    return channel_centre(ch) - 4e6


def header_ok(hdr):
    return len(hdr) == HEADER and hdr[0] == MAGIC0 and sum(struct.unpack("<12H", hdr)) & 0xFFFF == 0xFFFF


def parse_frame(hdr, psdu):
    hw = struct.unpack("<HHIHIhhHHH", hdr)
    _, flags, pair, chan_lqi, power, p_re, p_im, sym, dropped, _ = hw
    return dict(kind="frame", length=flags & 0x7F, fcs_ok=bool(flags & FLAG_FCS_OK), saturated=bool(flags & FLAG_SATURATED),
                pair=pair, channel=chan_lqi & 0xFF, lqi=chan_lqi >> 8, power=power, p=(p_re, p_im),
                symbols=sym & 0xFFF, timing_moves=sym >> 12, dropped=dropped, psdu=bytes(psdu))


def parse_status(hdr):
    _, seq, cand, conf, sfd, frames, fcs_fail, noise, sat, dropped, _ = struct.unpack("<HIHHHHHHHHH", hdr)
    return dict(kind="status", sequence=seq, candidates=cand, confirmed=conf, sfd=sfd, frames=frames, fcs_fail=fcs_fail,
                noise=noise, saturated=sat, dropped=dropped)


class RecordParser:
    """Splits the byte stream into records; skips bytes that do not start a valid header (counted in `skipped`)."""

    def __init__(self):
        self.buf = bytearray()
        self.skipped = 0

    def feed(self, data):
        self.buf += data
        out = []
        while len(self.buf) >= HEADER:
            if self.buf[0] != MAGIC0 or self.buf[1] not in (MAGIC_FRAME, MAGIC_STATUS) or not header_ok(bytes(self.buf[:HEADER])):
                del self.buf[0]
                self.skipped += 1
                continue
            hdr = bytes(self.buf[:HEADER])
            if self.buf[1] == MAGIC_STATUS:
                out.append(parse_status(hdr))
                del self.buf[:HEADER]
                continue
            n = hdr[2] & 0x7F
            if len(self.buf) < HEADER + n:
                break
            out.append(parse_frame(hdr, self.buf[HEADER:HEADER + n]))
            del self.buf[:HEADER + n]
        return out


CHIP_S = 0.5e-6             # one chip
ALIAS_OFFSET_HZ = 400e3     # real senders are within about +-200 kHz of each other (802.15.4: +-40 ppm each)


def carrier_offset_hz(frame):
    """The frame's carrier offset from the angle of the decoder's phase reference P: u = z conj(z one chip earlier)
    turns by 2 pi f Tc, and the symbol-0 template puts the ideal P at +90 degrees. Range +-1 MHz."""
    import math
    pr, pi = frame["p"]
    if not (pr or pi):
        return 0.0
    th = math.atan2(pi, pr) - math.pi / 2
    th = (th + math.pi) % (2 * math.pi) - math.pi
    return th / (2 * math.pi * CHIP_S)


def is_alias(frame):
    """A frame of a strong network three channels (15 MHz) away: outside the 16 Msps band it folds back 1 MHz from
    the channel centre, and a 1 MHz offset turns u by 180 degrees per chip, which the detector does not see. Its
    carrier offset gives it away (near +-1 MHz). Measured: real frames -60 and +20 kHz, aliases +-935 .. 990 kHz."""
    return abs(carrier_offset_hz(frame)) > ALIAS_OFFSET_HZ


def power_db(power):
    """The record's power ((sum of |z|^2) >> 8 over 128 filter outputs) in dB: relative, not calibrated to dBm."""
    import math
    return 10 * math.log10(max(power, 1))


class Pcap:
    """pcap writer: link type 195 (802.15.4 with FCS), or 283 (802.15.4 TAP: FCS type, channel, RSS, LQI per frame)."""

    def __init__(self, f, tap=False):
        self.f, self.tap = f, tap
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535,
                            LINKTYPE_IEEE802_15_4_TAP if tap else LINKTYPE_IEEE802_15_4_WITHFCS))

    def write(self, t, frame):
        data = frame["psdu"]
        if self.tap:
            tlvs = struct.pack("<HHB3x", 0, 1, 1)                                   # FCS type: 16-bit CRC
            tlvs += struct.pack("<HHf", 1, 4, power_db(frame["power"]))          # RSS: the relative dB of power_db, not dBm
            tlvs += struct.pack("<HHHBx", 3, 3, frame["channel"], 0)               # channel, page 0
            tlvs += struct.pack("<HHB3x", 10, 1, frame["lqi"])                     # LQI
            data = struct.pack("<BBH", 0, 0, 4 + len(tlvs)) + tlvs + data
        sec = int(t)
        self.f.write(struct.pack("<IIII", sec, int((t - sec) * 1e6), len(data), len(data)) + data)
        self.f.flush()


class Clock:
    """Host time of a record from its pair index (which wraps every 268 s): unwrapped against the run's start."""

    def __init__(self, t0):
        self.t0, self.base, self.last = t0, 0, None

    def __call__(self, pair):
        if self.last is not None and pair < self.last and self.last - pair > 1 << 31:
            self.base += 1 << 32
        self.last = pair
        return self.t0 + (self.base + pair) / PAIR_RATE


def run_records(link, seconds, on_record, stop_flag=lambda: False):
    """ESP_RUN; feeds every record to on_record(dict). Returns (status, value, skipped bytes)."""
    link.send(nb.ESP_RUN, seconds)
    parser = RecordParser()
    stopped = False
    t_last = time.monotonic()
    while True:
        if stop_flag() and not stopped:
            link.ser.write(nb.request(nb.ESP_STOP, 0, link._next_seq()))
            stopped = True
        if not link._fill(1, 0.05):
            if time.monotonic() - t_last > 10:
                raise nb.ProtocolError("no data for 10 s")
            continue
        t_last = time.monotonic()
        if link.buf[0] == nb.RESP_MAGIC and link._fill(16, 1.0):
            raw = bytes(link.buf[:16])
            import zlib
            if struct.unpack("<I", raw[12:16])[0] == zlib.crc32(raw[:12]):
                _, _, rop, status, _s, _, value = struct.unpack("<BBBBHHI", raw[:12])
                del link.buf[:16]
                if rop == nb.ESP_RUN:
                    for r in parser.feed(b""):
                        on_record(r)
                    return status, value, parser.skipped
                continue
        n = len(link.buf)
        data = link._take(n)
        for r in parser.feed(data):
            on_record(r)


def retune(link, channel):
    """Moves the radio to `channel` between runs (the firmware takes no commands but ESP_STOP during a run). The LO
    command returns once the PLL has locked: about 22 ms. Returns the LO in Hz."""
    _, lo = link.command(nb.ESP_SET_LO, int(round(channel_lo(channel))))
    link.command(SN_SET_CHANNEL, channel)
    return lo


def configure(link, channel, gain, shift, thresh, floor, fixed=False):
    link.command(nb.ESP_SET_RATE, nb.ESP_RATE_16M)
    link.command(nb.ESP_SET_WIDTH, 20)
    link.command(nb.ESP_SET_GAIN, gain)
    link.command(SN_SET_SHIFT, shift | (SN_SHIFT_FIXED if fixed else 0))
    link.command(SN_SET_THRESH, thresh | floor << 8)
    return retune(link, channel)


ALL_CHANNELS = "11-26"


def parse_channels(text):
    """'11-26', '11,15,20,25', '15-20,25' -> the channels in the order given, each once."""
    out = []
    for part in str(text).replace(" ", "").split(","):
        if not part:
            continue
        lo, dash, hi = part.partition("-")
        try:
            a, b = int(lo), int(hi if dash else lo)
        except ValueError:
            raise ValueError(f"bad channel list {text!r}: use for example 11-26 or 11,15,20,25") from None
        if not (11 <= a <= 26 and 11 <= b <= 26) or b < a:
            raise ValueError(f"bad channel range {part!r}: channels are 11 .. 26")
        out += [c for c in range(a, b + 1) if c not in out]
    if not out:
        raise ValueError("empty channel list")
    return out


def hop_records(link, channels, dwell, on_record, stop_flag=lambda: False, on_dwell=lambda channel, t0: None):
    """Listens on each channel in turn for `dwell` seconds until stop_flag(): retune, run, stop, next. A frame on
    the air while the radio changes channel (about 50 ms per hop) is missed. The chip's sample counter starts again
    with every run: on_dwell(channel, t0) gets the host time at the start of each run so the caller can restart its
    Clock. Returns (status, value, skipped bytes) like run_records; a failed run ends the loop."""
    skipped = 0
    status = value = 0
    k = 0
    while not stop_flag():
        ch = channels[k % len(channels)]
        k += 1
        if len(channels) > 1 or k == 1:
            retune(link, ch)
        on_dwell(ch, time.time())
        end = time.monotonic() + dwell
        status, value, sk = run_records(link, 0, on_record, stop_flag=lambda: stop_flag() or time.monotonic() >= end)
        skipped += sk
        if value:
            break
    return status, value, skipped


def describe(frame, t):
    p = frame["psdu"]
    fc = p[0] | p[1] << 8 if len(p) >= 2 else 0
    kind = {0: "beacon", 1: "data", 2: "ack", 3: "command"}.get(fc & 7, f"type {fc & 7}")
    return (f"{t:12.6f}  ch {frame['channel']}  {frame['length']:3d} B  {'FCS ok ' if frame['fcs_ok'] else 'FCS BAD'}  "
            f"{kind:7s}  seq {p[2] if len(p) > 2 else 0:3d}  LQI {frame['lqi']:3d}  {power_db(frame['power']):6.1f} dB"
            f"  {carrier_offset_hz(frame) / 1e3:+5.0f} kHz"
            f"{'  saturated' if frame['saturated'] else ''}  {p.hex()}")


def report_run(link, status, value, skipped, counts, elapsed):
    s = {name: link.stat(idx) for name, idx in (("candidates", SN_STAT_CANDIDATES), ("confirmed", SN_STAT_CONFIRMED),
                                               ("sfd", SN_STAT_SFD), ("frames", SN_STAT_FRAMES), ("fcs_fail", SN_STAT_FCS_FAIL),
                                               ("dropped", SN_STAT_DROPPED), ("errors", SN_STAT_ERRORS),
                                               ("commit_max", SN_STAT_COMMIT_MAX), ("frames_lost", SN_STAT_FRAMES_LOST),
                                               ("lane0", SN_STAT_LANE_MAX0), ("lane1", SN_STAT_LANE_MAX1),
                                               ("cut", SN_STAT_WINDOWS_CUT))}
    s0, s1 = link.stat(nb.ESP_STAT_SERVICE_MAX0), link.stat(nb.ESP_STAT_SERVICE_MAX1)
    print(f"{elapsed:.1f} s: {counts['frames']} frames ({counts['fcs_ok']} with a good FCS); on the chip {s['candidates']} "
          f"candidates, {s['confirmed']} preambles, {s['sfd']} SFDs, {s['frames']} frames, {s['fcs_fail']} FCS failures",
          file=sys.stderr)
    print(f"worst unit: core0 {s0} / core1 {s1} cycles ({100 * max(s0, s1) / LANE_BUDGET:.0f}% of {LANE_BUDGET}); longest "
          f"lane stage {s['lane0']} / {s['lane1']}, longest commit step {s['commit_max']}", file=sys.stderr)
    if s["cut"]:
        print(f"note: {s['cut']} search windows of 16 us were skipped because a unit ran out of time (strong "
              f"periodic interference)", file=sys.stderr)
    if s["dropped"] or s["errors"] or s["frames_lost"] or skipped:
        print(f"WARNING: {s['dropped']} records dropped (USB too slow), {s['errors']} decoder resets, {s['frames_lost']} frames "
              f"lost (too many in one unit), {skipped} stray bytes", file=sys.stderr)
    if value:
        print(f"RUN FAILED: code {value} ({nb.FAIL_NAMES.get(value, 'unknown')}), detail {link.stat(nb.ESP_STAT_DETAIL)}",
              file=sys.stderr)
        return 2
    return 0


def cmd_run(args):
    channels = parse_channels(args.hop) if args.hop else [args.channel]     # bad arguments fail before loading
    if args.hop and not 0.2 <= args.dwell <= 3600:
        raise ValueError("--dwell must be 0.2 .. 3600 s")
    port = board.ensure(board.SN154, port=args.port, bridge=args.bridge_port,
                        load="never" if args.no_load else ("always" if args.reload else "auto"), native=args.native,
                        image=args.image, log=lambda m: print(m, file=sys.stderr))
    link = nb.open_link(port)
    if link.stat(nb.ESP_STAT_RADIO) != 0:
        raise nb.ProtocolError("radio initialisation failed on the ESP32-S3")
    lo = configure(link, channels[0], args.gain, args.shift, args.thresh, args.floor, args.fixed_shift)
    if args.hop:
        print(f"hopping over channels {', '.join(map(str, channels))}, {args.dwell:g} s each", file=sys.stderr)
    else:
        print(f"channel {args.channel} ({channel_centre(args.channel) / 1e6:.0f} MHz), LO {lo / 1e6:.3f} MHz", file=sys.stderr)
    out = (sys.stdout.buffer if args.write == "-" else open(args.write, "wb")) if args.write else None
    pcap = Pcap(out, tap=args.tap) if out else None
    t0 = time.time()
    clock = Clock(t0)
    counts = dict(frames=0, fcs_ok=0, aliases=0)
    per_channel = {ch: 0 for ch in channels}

    def on_record(r):
        if r["kind"] == "status":
            if args.verbose:
                print(f"status: unit {r['sequence']}, noise {power_db(max(r['noise'], 1)):.1f} dB, "
                      f"{r['saturated']} saturated", file=sys.stderr)
            return
        if not r["fcs_ok"] and not args.bad_fcs:
            return
        if not args.keep_aliases and is_alias(r):
            counts["aliases"] += 1
            return
        counts["frames"] += 1
        counts["fcs_ok"] += r["fcs_ok"]
        per_channel[r["channel"]] = per_channel.get(r["channel"], 0) + 1
        t = clock(r["pair"])
        if pcap:
            pcap.write(t, r)
        if not pcap or args.verbose:
            print(describe(r, t - t0), file=sys.stderr if out is sys.stdout.buffer else sys.stdout, flush=True)

    stop = {"flag": False}
    signal.signal(signal.SIGINT, lambda *_: stop.__setitem__("flag", True))
    start = time.monotonic()
    try:
        if args.hop:
            def new_dwell(ch, t):
                nonlocal clock
                clock = Clock(t)
            deadline = start + args.seconds if args.seconds else None
            status, value, skipped = hop_records(
                link, channels, args.dwell, on_record, on_dwell=new_dwell,
                stop_flag=lambda: stop["flag"] or (deadline is not None and time.monotonic() >= deadline))
        else:
            status, value, skipped = run_records(link, args.seconds, on_record, stop_flag=lambda: stop["flag"])
    finally:
        if out and out is not sys.stdout.buffer:
            out.close()
    if counts["aliases"]:
        print(f"dropped {counts['aliases']} alias frames (a strong network three channels away, folded into this band; "
              f"--keep-aliases keeps them)", file=sys.stderr)
    if args.hop:
        print("frames per channel: " + ", ".join(f"{ch}: {n}" for ch, n in sorted(per_channel.items())), file=sys.stderr)
        busiest = max(per_channel.items(), key=lambda kv: kv[1])
        if busiest[1]:
            print(f"busiest: channel {busiest[0]} ({channel_centre(busiest[0]) / 1e6:.0f} MHz). The chip counters below "
                  f"cover the last dwell only.", file=sys.stderr)
    return report_run(link, status, value, skipped, counts, time.monotonic() - start)


def cmd_dspbench(args):
    port = board.ensure(board.SN154, port=args.port, bridge=args.bridge_port,
                        load="never" if args.no_load else ("always" if args.reload else "auto"), native=args.native,
                        image=args.image, log=lambda m: print(m, file=sys.stderr))
    link = nb.open_link(port)
    worst = 0
    for core in (0, 1):
        c = SN_BENCH_CORE1 if core else 0
        v = {w: link.command(SN_DSPBENCH, w | c)[1] for w in range(7)}
        total = max(v[SN_BENCH_LANE] + v[SN_BENCH_DECODER], v[SN_BENCH_LANE_NOISE] + v[SN_BENCH_DECODER_NOISE])
        worst = max(worst, total)
        print(f"core {core}: lane {v[0]} + decoder {v[1]} cycles in a frame, lane {v[5]} + decoder {v[6]} in strong noise: "
              f"worst {100 * total / LANE_BUDGET:.0f}% of {LANE_BUDGET}; {v[2]} test frame(s) decoded, {v[3]} candidates, "
              f"{v[4]} SIMD/C differences")
        if v[2] != 1 or v[4]:
            print("FAILED: the test frame was not decoded exactly once, or SIMD and C differ", file=sys.stderr)
            return 1
    return 0 if worst <= LANE_BUDGET else 2


def selftest():
    import io
    import random
    rng = random.Random(1)
    psdu = bytes([0x41, 0x88, 7]) + bytes(rng.randrange(256) for _ in range(20))

    def rec(words, payload=b""):
        words = list(words) + [0]
        words[-1] = 0xFFFF - (sum(words) & 0xFFFF)
        return struct.pack("<12H", *words) + payload

    frame = rec([0x54E5, len(psdu) | FLAG_FCS_OK, 0x5678, 0x1234, 15 | 200 << 8, 1000, 0, 100 & 0xFFFF, (-50) & 0xFFFF,
                 52 | 2 << 12, 0], psdu)
    status = rec([0x53E5, 77, 0, 5, 4, 3, 2, 1, 40, 0, 0])
    stream = b"\x00\xE5\x54junk" + frame + status + frame[:10]
    p = RecordParser()
    got = []
    for i in range(0, len(stream), 7):
        got += p.feed(stream[i:i + 7])
    got += p.feed(frame[10:])
    assert [r["kind"] for r in got] == ["frame", "status", "frame"], got
    f = got[0]
    assert f["psdu"] == psdu and f["fcs_ok"] and f["channel"] == 15 and f["lqi"] == 200 and f["pair"] == 0x12345678
    assert f["p"] == (100, -50) and f["symbols"] == 52 and f["timing_moves"] == 2 and f["power"] == 1000
    assert got[1]["sequence"] == 77 and got[1]["candidates"] == 5 and got[1]["noise"] == 40
    assert p.skipped == 7
    for tap in (False, True):
        buf = io.BytesIO()
        Pcap(buf, tap=tap).write(1.5, f)
        raw = buf.getvalue()
        assert struct.unpack("<I", raw[20:24])[0] == (LINKTYPE_IEEE802_15_4_TAP if tap else LINKTYPE_IEEE802_15_4_WITHFCS)
        incl = struct.unpack("<I", raw[32:36])[0]
        assert raw[40 + incl - len(psdu):] == psdu and len(raw) == 40 + incl
    c = Clock(100.0)
    assert c(0xFFFFFF00) < c(0x100)
    assert channel_lo(11) == 2401e6 and channel_lo(26) == 2476e6
    print("selftest ok")
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="espdr-154", description=__doc__.split("\n\n")[0],
                                epilog=__doc__.split("\n\n", 1)[1], formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-V", "--version", action="version", version=f"espdr-154 {__version__}")
    p.add_argument("command", nargs="?", choices=("run", "dspbench", "selftest", "extcap-install", "extcap-uninstall"),
                   default="run")
    p.add_argument("--selftest", action="store_true", help="same as the command selftest")
    p.add_argument("-c", "--channel", type=int, default=15, help="802.15.4 channel 11..26 (default 15)")
    p.add_argument("--seconds", type=int, default=0, help="run time, 0 = until Ctrl-C (default)")
    p.add_argument("-w", "--write", metavar="FILE", help="write the frames to a pcap file (- for standard output, e.g. "
                   "into wireshark -k -i -)")
    p.add_argument("--hop", nargs="?", const=ALL_CHANNELS, metavar="CHANNELS",
                   help="hop over channels instead of staying on -c: all of them (11-26) or a list such as 11,15,20,25 or "
                        "15-20; frames keep their channel (pcap with --tap: wpan-tap.ch_num)")
    p.add_argument("--dwell", type=float, default=1.0, metavar="SECONDS",
                   help="with --hop: time on each channel (default 1; changing channel takes about 50 ms)")
    p.add_argument("--keep-aliases", action="store_true",
                   help="keep frames whose carrier is about 1 MHz off: copies of a strong network three channels away "
                        "(dropped by default)")
    p.add_argument("--tap", action="store_true", help="pcap with the 802.15.4 TAP header (channel, RSS, LQI)")
    p.add_argument("--bad-fcs", action="store_true", help="keep frames whose FCS is wrong too")
    p.add_argument("-v", "--verbose", action="store_true", help="also print status records and, with -w, the frames")
    dsp = p.add_argument_group("receiver")
    dsp.add_argument("--gain", type=int, default=60, metavar="N", help="gain selector 0..127 (default 60)")
    dsp.add_argument("--shift", type=int, default=15, metavar="N",
                     help="scaling of the differential product: the smallest shift, raised block by block for strong "
                          "signals (default 15)")
    dsp.add_argument("--fixed-shift", action="store_true", help="use --shift everywhere instead (no adaptation)")
    dsp.add_argument("--thresh", type=int, default=16, metavar="N", help="detection threshold N/32 of the window's magnitude (default 16)")
    dsp.add_argument("--floor", type=int, default=64, metavar="N", help="minimum window magnitude for a detection (default 64)")
    p.add_argument("--extcap-dir", metavar="DIR", help="with extcap-install / extcap-uninstall: Wireshark's extcap folder "
                   "(default: the personal one, as tshark -G folders reports it)")
    brd = p.add_argument_group("board")
    brd.add_argument("--port", metavar="DEVICE", help="the board's native USB port (default: find it)")
    brd.add_argument("--bridge-port", metavar="DEVICE", help="the board's USB-UART port, used to load the firmware")
    brd.add_argument("--no-load", action="store_true", help="do not load firmware: fail if the sniffer is not running")
    brd.add_argument("--reload", action="store_true", help="load the sniffer firmware even if it is running")
    brd.add_argument("--native", action="store_true", help="load through the native port (hold BOOT, tap RESET first)")
    brd.add_argument("--image", metavar="FILE", help="the sniffer image to load (default: the package's or firmware/build-154)")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "selftest" or args.selftest:
        return selftest()
    if args.command in ("extcap-install", "extcap-uninstall"):
        from . import extcap154
        try:
            (extcap154.install if args.command == "extcap-install" else extcap154.uninstall)(args.extcap_dir)
        except OSError as e:
            print(f"espdr-154: {e}", file=sys.stderr)
            return 1
        return 0
    try:
        return cmd_dspbench(args) if args.command == "dspbench" else cmd_run(args)
    except (board.BoardError, nb.ProtocolError, ValueError) as e:
        print(f"espdr-154: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
