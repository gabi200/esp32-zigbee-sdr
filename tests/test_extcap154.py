"""The Wireshark extcap of the 802.15.4 sniffer (no hardware: the board and the link are replaced)."""
import re
import struct
import threading

import pytest

from espdr import extcap154 as X
from espdr import sniff154_link as L

SENTENCE = re.compile(r"^(extcap|interface|dlt|arg|value) (\{[a-z_]+=[^{}]*\})+$")


@pytest.mark.parametrize("text", [X.interfaces(), X.dlts(), X.config()])
def test_every_line_is_an_extcap_sentence(text):
    lines = text.strip().split("\n")
    assert lines and all(SENTENCE.match(line) for line in lines), lines


def test_config_offers_every_channel_and_hopping_with_one_default():
    values = [line for line in X.config().splitlines() if line.startswith("value {arg=0}")]
    assert [int(re.search(r"\{value=(\d+)\}", v).group(1)) for v in values] == [0] + list(range(11, 27))
    assert sum("{default=true}" in v for v in values) == 1
    assert "{display=20 (2450 MHz)}" in X.config()


def test_the_dialog_options_are_options_of_the_capture():
    calls = re.findall(r"\{call=(--[a-z-]+)\}", X.config())
    known = {o for a in X.build_parser()._actions for o in a.option_strings}
    assert calls and set(calls) <= known


def test_dispatch(capsys):
    assert X.main(["--extcap-interfaces", "--extcap-version=4.6"]) == 0
    assert "interface {value=espdr154}" in capsys.readouterr().out
    assert X.main(["--extcap-interface", "espdr154", "--extcap-dlts"]) == 0
    assert "{number=283}" in capsys.readouterr().out
    assert X.main(["--extcap-interface", "other", "--extcap-dlts"]) == 1
    assert X.main(["--extcap-interface", "espdr154", "--capture"]) == 1                     # no --fifo
    assert X.main(["--extcap-interface", "espdr154", "--capture", "--fifo", "x", "--channel", "27"]) == 1
    assert X.main(["--some-future-option", "--extcap-interfaces"]) == 0


def test_wrappers():
    win = X.wrapper_text(r"C:\Python\python.exe", r"C:\src", True)
    assert win.startswith("@echo off\r\n") and '"C:\\Python\\python.exe" -m espdr.extcap154 %*' in win
    sh = X.wrapper_text("/usr/bin/python3", "/src", False)
    assert sh.startswith("#!/bin/sh\n") and 'exec "/usr/bin/python3" -m espdr.extcap154 "$@"' in sh


def test_install_and_uninstall(tmp_path):
    path = X.install(str(tmp_path / "extcap"), log=lambda m: None)
    text = open(path).read()
    assert "espdr.extcap154" in text
    X.uninstall(str(tmp_path / "extcap"), log=lambda m: None)
    assert not list((tmp_path / "extcap").iterdir())


def _control(path, messages):
    with open(path, "wb") as f:
        for indicator, payload in messages:
            f.write(bytes([indicator]) + len(payload).to_bytes(3, "big") + payload)


def test_control_pipe_quit_and_close(tmp_path):
    p = tmp_path / "ctl"
    _control(p, [(ord("T"), b"\x00\x01ab"), (ord("Q"), b"")])
    stop = threading.Event()
    X.watch_control(str(p), stop).join(2)
    assert stop.is_set()
    _control(p, [(ord("T"), b"\x00\x01")])                   # no QUIT, but the pipe ends: stop as well
    stop = threading.Event()
    X.watch_control(str(p), stop).join(2)
    assert stop.is_set()


def _frame(psdu, ok=True, pair=1000):
    return dict(kind="frame", length=len(psdu), fcs_ok=ok, saturated=False, pair=pair, channel=20, lqi=200, power=1000,
                p=(0, 0), symbols=0, timing_moves=0, dropped=0, psdu=psdu)


class FakeLink:
    def stat(self, index):
        return 0


@pytest.fixture
def fake_board(monkeypatch):
    from espdr import board, nb
    seen = {}
    monkeypatch.setattr(board, "_ports", lambda: [])
    monkeypatch.setattr(board, "bridge_ports", lambda: [])
    monkeypatch.setattr(board, "ensure", lambda kind, **kw: seen.update(kw) or "COM7")
    monkeypatch.setattr(nb, "open_link", lambda port: FakeLink())
    monkeypatch.setattr(L, "configure", lambda link, ch, *a: seen.update(channel=ch))
    monkeypatch.setattr(L, "retune", lambda link, ch: seen.setdefault("tuned", []).append(ch))
    return seen


def _packets(raw):
    assert struct.unpack("<I", raw[20:24])[0] == L.LINKTYPE_IEEE802_15_4_TAP
    out, k = [], 24
    while k < len(raw):
        n = struct.unpack("<I", raw[k + 8:k + 12])[0]
        out.append(raw[k + 16:k + 16 + n])
        k += 16 + n
    return out


@pytest.mark.parametrize("bad_fcs,expected", [(False, 2), (True, 3)])
def test_capture_writes_the_frames_into_the_fifo(tmp_path, monkeypatch, fake_board, bad_fcs, expected):
    frames = [_frame(b"\x02\x00\x01\xaa\xbb"), _frame(b"\x02\x00\x02\xcc\xdd", ok=False), _frame(b"\x41\x88\x03\x00\x00")]

    def run(link, seconds, on_record, stop_flag):
        on_record(dict(kind="status"))
        for f in frames:
            on_record(f)
        return 0, 0, 0

    monkeypatch.setattr(L, "run_records", run)
    fifo = tmp_path / "fifo"
    args = ["--extcap-interface", "espdr154", "--capture", "--fifo", str(fifo), "--channel", "20"]
    assert X.main(args + (["--bad-fcs"] if bad_fcs else [])) == 0
    pkts = _packets(fifo.read_bytes())
    assert len(pkts) == expected and pkts[0].endswith(b"\x02\x00\x01\xaa\xbb")
    assert fake_board["channel"] == 20 and fake_board["native"] is True


def test_a_closed_pipe_stops_the_run(tmp_path, monkeypatch, fake_board):
    state = {}

    def run(link, seconds, on_record, stop_flag):
        on_record(_frame(b"\x02\x00\x01\xaa\xbb"))
        state["stopped"] = stop_flag()
        return 0, 0, 0

    def broken(self, t, frame):
        raise BrokenPipeError

    monkeypatch.setattr(L, "run_records", run)
    monkeypatch.setattr(L.Pcap, "write", broken)
    assert X.main(["--extcap-interface", "espdr154", "--capture", "--fifo", str(tmp_path / "f")]) == 0
    assert state["stopped"]


def test_board_errors_go_to_stderr(tmp_path, monkeypatch, capsys, fake_board):
    from espdr import board
    monkeypatch.setattr(board, "_ports", lambda: [type("P", (), {"device": "COM7"})()])
    assert X.main(["--extcap-interface", "espdr154", "--capture", "--fifo", str(tmp_path / "f"), "--port", "COM99"]) == 1
    assert "COM99 not found (present: COM7)" in capsys.readouterr().err


def test_open_link_clears_rts(monkeypatch):
    import serial
    from espdr import nb

    class Port:
        def __init__(self, *a, **kw):
            self.rts, self.dtr, self.is_open = True, True, True

        def close(self):
            self.is_open = False

    monkeypatch.setattr(serial, "Serial", Port)
    link = nb.open_link("COM7")
    assert link.ser.rts is False and link.ser.dtr is True


def test_aliases_are_not_passed_to_wireshark(tmp_path, monkeypatch, fake_board):
    real, alias = _frame(b"\x02\x00\x01\xaa\xbb"), _frame(b"\x02\x00\x02\xcc\xdd")
    real["p"], alias["p"] = (-537, 9437), (-2377, -11612)
    monkeypatch.setattr(L, "run_records", lambda link, s, on, stop_flag: [on(real), on(alias)] and (0, 0, 0))
    fifo = tmp_path / "fifo"
    assert X.main(["--extcap-interface", "espdr154", "--capture", "--fifo", str(fifo), "--channel", "20"]) == 0
    assert len(_packets(fifo.read_bytes())) == 1


def test_channel_0_hops(tmp_path, monkeypatch, fake_board):
    runs = []

    def run(link, seconds, on_record, stop_flag):
        runs.append(fake_board["tuned"][-1])
        f = _frame(b"\x02\x00\x01\xaa\xbb", pair=16_000_000)        # 1 s into each run
        f["channel"] = runs[-1]
        on_record(f)
        if len(runs) == 4:
            raise BrokenPipeError                       # stands in for Wireshark ending the capture
        return 0, 0, 0

    monkeypatch.setattr(L, "run_records", run)
    fifo = tmp_path / "fifo"
    with pytest.raises(BrokenPipeError):
        X.main(["--extcap-interface", "espdr154", "--capture", "--fifo", str(fifo), "--channel", "0",
                "--hop-channels", "15,20,25", "--dwell", "0.5"])
    assert runs == [15, 20, 25, 15]
    pkts = fifo.read_bytes()
    times = []
    k = 24
    while k < len(pkts):
        sec, usec, n = struct.unpack("<III", pkts[k:k + 12])
        times.append(sec + usec / 1e6)
        k += 16 + n
    assert len(times) == 4 and all(b >= a for a, b in zip(times, times[1:]))   # the clock restarts with every run


@pytest.mark.parametrize("extra", [["--hop-channels", "9-12"], ["--dwell", "0.05"]])
def test_bad_hop_settings_are_reported(tmp_path, capsys, fake_board, extra):
    assert X.main(["--extcap-interface", "espdr154", "--capture", "--fifo", str(tmp_path / "f"), "--channel", "0"] + extra) == 1
    assert "espdr-154:" in capsys.readouterr().err
