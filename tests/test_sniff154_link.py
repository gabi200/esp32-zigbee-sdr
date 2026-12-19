from espdr import board, sniff154_link as L


def test_selftest_parser_and_pcap():
    assert L.selftest() == 0


def test_channel_lo():
    assert L.channel_centre(15) == 2425e6 and L.channel_lo(15) == 2421e6


def test_sniffer_build_flag_is_its_own_kind():
    assert board.kind_of(board.CTL_BUILD_NARROWBAND | board.CTL_BUILD_SNIFF154) == board.SN154
    assert board.kind_of(board.CTL_BUILD_NARROWBAND) == board.RX


# --- channel hopping ----------------------------------------------------------------------------------------------------------------

import math  # noqa: E402

import pytest  # noqa: E402


@pytest.mark.parametrize("text,channels", [("11-26", list(range(11, 27))), ("11,15,20,25", [11, 15, 20, 25]),
                                           ("15-17, 25", [15, 16, 17, 25]), ("20,15,20", [20, 15]), ("18", [18])])
def test_parse_channels(text, channels):
    assert L.parse_channels(text) == channels


@pytest.mark.parametrize("text", ["10-12", "11-27", "20-15", "x", "", "11-"])
def test_parse_channels_rejects(text):
    with pytest.raises(ValueError):
        L.parse_channels(text)


def test_hop_records_visits_the_channels_in_turn(monkeypatch):
    tuned, dwells = [], []
    monkeypatch.setattr(L, "retune", lambda link, ch: tuned.append(ch))

    def run(link, seconds, on_record, stop_flag):
        on_record(dict(kind="frame", channel=tuned[-1]))
        while not stop_flag():                    # the dwell ends by time
            pass
        return 0, 0, 1

    monkeypatch.setattr(L, "run_records", run)
    seen = []
    rounds = {"n": 0}

    def stop():
        return len(dwells) >= 5 and rounds["n"] >= 5

    def on_dwell(ch, t0):
        dwells.append((ch, t0))
        rounds["n"] += 1

    status, value, skipped = L.hop_records(None, [11, 15, 20], 0.01, lambda r: seen.append(r["channel"]),
                                           stop_flag=stop, on_dwell=on_dwell)
    assert tuned == [11, 15, 20, 11, 15] and seen == tuned and [c for c, _ in dwells] == tuned
    assert all(b[1] >= a[1] for a, b in zip(dwells, dwells[1:])) and skipped == 5 and value == 0


def test_hop_records_stops_on_a_failed_run(monkeypatch):
    monkeypatch.setattr(L, "retune", lambda link, ch: None)
    monkeypatch.setattr(L, "run_records", lambda link, s, on, stop_flag: (5, 7, 0))
    assert L.hop_records(None, [11, 12], 0.01, lambda r: None) == (5, 7, 0)


def test_one_channel_is_tuned_once(monkeypatch):
    tuned, n = [], {"runs": 0}
    monkeypatch.setattr(L, "retune", lambda link, ch: tuned.append(ch))

    def run(link, s, on, stop_flag):
        n["runs"] += 1
        return 0, 0, 0

    monkeypatch.setattr(L, "run_records", run)
    L.hop_records(None, [20], 0.01, lambda r: None, stop_flag=lambda: n["runs"] >= 3)
    assert tuned == [20]


def _p_for(offset_hz, mag=10000):
    th = 2 * math.pi * offset_hz * L.CHIP_S + math.pi / 2
    return round(mag * math.cos(th)), round(mag * math.sin(th))


@pytest.mark.parametrize("offset", [0, 18e3, -60e3, 150e3, -200e3, 935e3, -985e3])
def test_carrier_offset_from_p(offset):
    assert abs(L.carrier_offset_hz(dict(p=_p_for(offset))) - offset) < 2e3


def test_aliases_are_the_frames_about_1_mhz_off():
    # P values recorded on the board: channel 20 frames, and their copies seen tuned to 17 and 23
    real = [(-537, 9437), (1503, 7864), (2387, 12798)]
    alias = [(-2377, -11612), (496, -10178), (-2259, -12724), (571, -8984)]
    assert not any(L.is_alias(dict(p=p)) for p in real)
    assert all(L.is_alias(dict(p=p)) for p in alias)
    assert not L.is_alias(dict(p=(0, 0)))
