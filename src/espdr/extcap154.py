"""Wireshark extcap for the 802.15.4 sniffer: the board appears in Wireshark's interface list as
"ESP32-S3 802.15.4 sniffer (Zigbee, Thread)", with the channel and options in its capture dialog.

Wireshark calls this program (through the wrapper `espdr-154 extcap-install` puts into its extcap folder) with:

  --extcap-interfaces                              the interface list
  --extcap-interface espdr154 --extcap-dlts        the link type: 283, IEEE 802.15.4 TAP (channel, RSS, LQI per frame)
  --extcap-interface espdr154 --extcap-config      the options of the capture dialog
  --extcap-interface espdr154 --capture --fifo P   capture into the pipe P until Wireshark stops it

Wireshark stops a capture by closing the pipe, by SIGTERM (Linux, macOS), by a QUIT message on the control pipe
(newer versions, all systems) or, on Windows before that, by terminating the process: `nb.open_link` makes the last
one harmless for the firmware in the board's RAM.
"""
from __future__ import annotations

import argparse
import os
import signal
import struct
import sys
import threading
import time

from . import __version__

INTERFACE = "espdr154"
HELP_URL = "https://github.com/gabi200/esp32-zigbee-sdr/blob/main/docs/zigbee.md"
CTRL_QUIT = ord("Q")


def channel_mhz(ch: int) -> int:
    return 2405 + 5 * (ch - 11)


def interfaces() -> str:
    return (f"extcap {{version={__version__}}}{{help={HELP_URL}}}\n"
            f"interface {{value={INTERFACE}}}{{display=ESP32-S3 802.15.4 sniffer (Zigbee, Thread)}}{{control=2}}\n")


def dlts() -> str:
    return "dlt {number=283}{name=IEEE802_15_4_TAP}{display=IEEE 802.15.4 with TAP header (channel, RSS, LQI)}\n"


def config() -> str:
    lines = [
        "arg {number=0}{call=--channel}{display=Channel}{type=selector}{required=true}"
        "{tooltip=802.15.4 channel. Zigbee networks often use 11, 15, 20 or 25; Home Assistant shows yours. "
        "All channels: hop as set under Channel hopping}",
        "arg {number=1}{call=--bad-fcs}{display=Keep frames with a bad FCS}{type=boolflag}{default=false}"
        "{tooltip=Also pass frames whose checksum is wrong (marked bad in Wireshark)}",
        "arg {number=2}{call=--port}{display=Serial port}{type=string}{placeholder=found automatically}"
        "{tooltip=The board's native USB port (COM7, /dev/ttyACM0); empty: find it}{group=Board}",
        "arg {number=3}{call=--reload}{display=Load the firmware again}{type=boolflag}{default=false}"
        "{tooltip=Load the sniffer into the board's RAM even if it is running already}{group=Board}",
        "arg {number=4}{call=--image}{display=Firmware image}{type=fileselect}{mustexist=true}"
        "{tooltip=Empty: the package's image or firmware/build-154}{group=Board}",
        "arg {number=5}{call=--gain}{display=Gain selector}{type=integer}{range=0,127}{default=60}"
        "{tooltip=Receiver gain 0..127; lower it if strong nearby devices are marked saturated}{group=Receiver}",
        "arg {number=6}{call=--thresh}{display=Detection threshold}{type=integer}{range=4,31}{default=16}"
        "{tooltip=N/32 of the window's magnitude; lower finds weaker preambles}{group=Receiver}",
        "arg {number=7}{call=--hop-channels}{display=Channels to visit}{type=string}{default=11-26}"
        "{validation=^[0-9][0-9 ,-]*$}"
        "{tooltip=With Channel = All channels: a range or a list, such as 11-26 or 11,15,20,25}{group=Channel hopping}",
        "arg {number=8}{call=--dwell}{display=Time per channel (s)}{type=double}{range=0.2,60}{default=1.0}"
        "{tooltip=Changing channel takes about 50 ms, during which frames are missed}{group=Channel hopping}",
    ]
    lines.append("value {arg=0}{value=0}{display=All channels (hop)}{default=false}")
    for ch in range(11, 27):
        lines.append(f"value {{arg=0}}{{value={ch}}}{{display={ch} ({channel_mhz(ch)} MHz)}}"
                     f"{{default={'true' if ch == 15 else 'false'}}}")
    return "\n".join(lines) + "\n"


def watch_control(path: str, stop: threading.Event) -> threading.Thread:
    """Reads the control pipe (Wireshark's sync-pipe framing: an indicator byte, a 3-byte big-endian length, the
    payload) and sets `stop` on a QUIT message or when the pipe closes."""
    def run():
        try:
            with open(path, "rb") as f:
                while not stop.is_set():
                    head = f.read(4)
                    if len(head) < 4:
                        break
                    n = int.from_bytes(head[1:4], "big")
                    if n:
                        f.read(n)
                    if head[0] == CTRL_QUIT:
                        break
        except OSError:
            pass
        stop.set()
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def capture(a) -> int:
    from . import board, nb
    from . import sniff154_link as L

    def log(msg):                       # errors only: Wireshark shows anything on stderr as an error
        print(msg, file=sys.stderr, flush=True)

    stop = threading.Event()
    for sig in (signal.SIGINT, getattr(signal, "SIGTERM", None)):
        if sig is not None:
            signal.signal(sig, lambda *_: stop.set())
    if a.extcap_control_in:
        watch_control(a.extcap_control_in, stop)

    # Open the pipe and write the pcap header first: Wireshark waits for it, and loading the firmware takes ~8 s.
    out = open(a.fifo, "wb")
    pcap = L.Pcap(out, tap=True)
    try:
        channels = L.parse_channels(a.hop_channels) if a.channel == 0 else [a.channel]
        if a.channel == 0 and not 0.2 <= a.dwell <= 60:
            raise ValueError("the time per channel must be 0.2 .. 60 s")
        if a.port and a.port not in [p.device for p in board._ports()]:
            present = ", ".join(p.device for p in board._ports()) or "none"
            raise board.BoardError(f"serial port {a.port} not found (present: {present}); leave Serial port empty to find "
                                   "the board")
        native = not board.bridge_ports()                     # a board with only its native USB port loads through it
        port = board.ensure(board.SN154, port=a.port or None, load="always" if a.reload else "auto",
                            native=native, image=a.image or None, log=lambda m: None)
        link = nb.open_link(port)
        if link.stat(nb.ESP_STAT_RADIO) != 0:
            raise nb.ProtocolError("radio initialisation failed on the ESP32-S3")
        L.configure(link, channels[0], a.gain, 15, a.thresh, 64)
        clock = L.Clock(time.time())

        def new_dwell(ch, t):
            nonlocal clock
            clock = L.Clock(t)

        def on_record(r):
            if r["kind"] != "frame" or stop.is_set() or (not r["fcs_ok"] and not a.bad_fcs) or L.is_alias(r):
                return
            try:
                pcap.write(clock(r["pair"]), r)
            except OSError:                                   # Wireshark closed the pipe
                stop.set()

        if a.channel == 0:
            status, value, _ = L.hop_records(link, channels, a.dwell, on_record, stop_flag=stop.is_set, on_dwell=new_dwell)
        else:
            status, value, _ = L.run_records(link, 0, on_record, stop_flag=stop.is_set)
        if value:
            log(f"the run failed on the chip: code {value} ({nb.FAIL_NAMES.get(value, 'unknown')})")
            return 1
        return 0
    except (board.BoardError, nb.ProtocolError, ValueError) as e:
        log(f"espdr-154: {e}")
        return 1
    finally:
        try:
            out.close()
        except OSError:
            pass


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="espdr-154-extcap", description=__doc__.split("\n\n")[0])
    p.add_argument("--extcap-interfaces", action="store_true")
    p.add_argument("--extcap-version")
    p.add_argument("--extcap-interface")
    p.add_argument("--extcap-dlts", action="store_true")
    p.add_argument("--extcap-config", action="store_true")
    p.add_argument("--extcap-capture-filter")
    p.add_argument("--extcap-control-in")
    p.add_argument("--extcap-control-out")
    p.add_argument("--capture", action="store_true")
    p.add_argument("--fifo")
    p.add_argument("--channel", type=int, default=15)
    p.add_argument("--bad-fcs", action="store_true")
    p.add_argument("--port", default="")
    p.add_argument("--reload", action="store_true")
    p.add_argument("--image", default="")
    p.add_argument("--gain", type=int, default=60)
    p.add_argument("--thresh", type=int, default=16)
    p.add_argument("--hop-channels", default="11-26")
    p.add_argument("--dwell", type=float, default=1.0)
    return p


def main(argv=None) -> int:
    a, _unknown = build_parser().parse_known_args(argv)      # newer Wireshark versions may pass more options
    if a.extcap_interfaces:
        sys.stdout.write(interfaces())
        return 0
    if a.extcap_interface and a.extcap_interface != INTERFACE:
        print(f"unknown interface {a.extcap_interface}", file=sys.stderr)
        return 1
    if a.extcap_dlts:
        sys.stdout.write(dlts())
        return 0
    if a.extcap_config:
        sys.stdout.write(config())
        return 0
    if a.capture:
        if not a.fifo:
            print("--capture needs --fifo", file=sys.stderr)
            return 1
        if not (a.channel == 0 or 11 <= a.channel <= 26):
            print("channel must be 11..26, or 0 to hop", file=sys.stderr)
            return 1
        return capture(a)
    print("this is a Wireshark extcap: install it with `espdr-154 extcap-install`", file=sys.stderr)
    return 1


# --- installation ---------------------------------------------------------------------------------------------------

def _tshark() -> str | None:
    import shutil
    found = shutil.which("tshark")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles", r"C:\Program Files"), "/Applications/Wireshark.app/Contents/MacOS"):
        for name in ("Wireshark/tshark.exe", "tshark"):
            path = os.path.join(base, name)
            if os.path.isfile(path):
                return path
    return None


def personal_extcap_dir() -> str:
    """Wireshark's personal extcap folder, as `tshark -G folders` reports it; a default per system without tshark."""
    import subprocess
    tshark = _tshark()
    if tshark:
        try:
            text = subprocess.run([tshark, "-G", "folders"], capture_output=True, text=True, timeout=20).stdout
            for line in text.splitlines():
                if line.lower().startswith("personal extcap path:"):
                    return line.split(":", 1)[1].strip()
        except (OSError, subprocess.SubprocessError):
            pass
    if sys.platform == "win32":
        return os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "Wireshark", "extcap")
    return os.path.expanduser("~/.local/lib/wireshark/extcap")


def wrapper_text(python: str, pythonpath: str, windows: bool) -> str:
    if windows:
        return f'@echo off\r\nset "PYTHONPATH={pythonpath}"\r\n"{python}" -m espdr.extcap154 %*\r\n'
    return f'#!/bin/sh\nPYTHONPATH="{pythonpath}" exec "{python}" -m espdr.extcap154 "$@"\n'


def install(directory: str | None = None, log=print) -> str:
    """Writes the wrapper Wireshark runs into its extcap folder; returns its path. The wrapper calls this Python with
    the folder holding the `espdr` package on its path, so it works from an installed package and from a checkout."""
    windows = sys.platform == "win32"
    directory = directory or personal_extcap_dir()
    os.makedirs(directory, exist_ok=True)
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(directory, "espdr154.bat" if windows else "espdr154")
    with open(path, "w", newline="") as f:
        f.write(wrapper_text(sys.executable, pkg_parent, windows))
    if not windows:
        os.chmod(path, 0o755)
    log(f"installed {path}")
    log("restart Wireshark (or Capture -> Refresh Interfaces): the interface is "
        "\"ESP32-S3 802.15.4 sniffer (Zigbee, Thread)\"; the gear icon next to it sets the channel")
    return path


def uninstall(directory: str | None = None, log=print) -> None:
    directory = directory or personal_extcap_dir()
    for name in ("espdr154.bat", "espdr154"):
        path = os.path.join(directory, name)
        if os.path.exists(path):
            os.remove(path)
            log(f"removed {path}")


if __name__ == "__main__":
    sys.exit(main())
