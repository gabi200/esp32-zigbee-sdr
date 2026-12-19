from espdr import board, sniff154_link as L


def test_selftest_parser_and_pcap():
    assert L.selftest() == 0


def test_channel_lo():
    assert L.channel_centre(15) == 2425e6 and L.channel_lo(15) == 2421e6


def test_sniffer_build_flag_is_its_own_kind():
    assert board.kind_of(board.CTL_BUILD_NARROWBAND | board.CTL_BUILD_SNIFF154) == board.SN154
    assert board.kind_of(board.CTL_BUILD_NARROWBAND) == board.RX
