# Zigbee and Thread receiver (`espdr-154`)

An ESP32-S3 board becomes a receiver for IEEE 802.15.4 at 2.4 GHz, the radio layer under **Zigbee** and **Thread**. The chip's
Wi-Fi radio has no 802.15.4 mode; this firmware takes its raw I/Q stream instead (16 Msps, the same trick as the rest of this project) and
demodulates O-QPSK in software on the chip: channel filter, chip-rate differential detection, preamble search, symbol decisions, frame
check. The board sends each decoded frame over USB; Wireshark shows them live, with the board as one of its capture interfaces, or
`espdr-154` writes them to a pcap.

It only listens. The firmware contains no transmit code at all (CI checks the image for it).

```
2.4 GHz ──► ESP32-S3 radio, raw I/Q 16 Msps ──► filter, 4 Msps ──► u = z·z*(1 chip) ──► preamble gate + search
                                                                                         │
                       USB ◄── frame records ◄── FCS check ◄── 802.15.4 decoder ◄────────┘
                        │
                        └──► espdr-154 ──► pcap / Wireshark (link type 195 or 283 with channel, power, LQI)
```

## What it does today

* All 16 channels (11 to 26), one at a time, or hopping over several (to find a network, or watch more than one).
* Every frame with a good FCS, and the bad ones if you ask (`--bad-fcs`).
* Per frame: channel, a link quality value (LQI), the signal power (relative dB, not calibrated), a timestamp from the sample clock.
* Signals from very weak to strong: the scaling adapts every 32 µs, so a near device and a far one answering it 0.2 ms later both decode.
* Tested on one board against a real home Zigbee network (Home Assistant, ZHA) on channel 20: in 90 s every data frame of the network's
  devices was received (counted from the gaps in their MAC sequence numbers), no FCS failure, Wireshark decodes the capture as Zigbee.

Not yet:

* **Thread** uses the same radio layer, so its frames are received the same way, but it has not been tested on a Thread network yet.
* Weak, distant devices: a battery sensor whose short polls are below the receiver's sensitivity is missed, while the answers of its
  parent are received. The software demodulator is non-coherent and the Wi-Fi front end is not built for 802.15.4; expect a few dB less
  sensitivity than a dedicated 802.15.4 chip.
* Channel 18 (2440 MHz) has a spur of the board's own clock in it; it is not cancelled yet.
* No comparison against a reference sniffer has been made yet (milestone M3 in [the design notes](research/PLAN-154-SNIFFER.md)).

## Hardware

Any ESP32-S3 board. One with two USB ports (native USB plus a USB-UART bridge) loads the firmware without buttons; a board with only the
native port works too (`--native`, see below). The firmware runs from RAM: nothing is written to the flash, and a reset brings back
whatever the board ran before.

## Install

The sniffer is not in the release wheels yet: install from this repository.

```sh
python -m pip install -e .                                    # espdr-154, espdr-rx, espdr-tx and their dependencies
make -C firmware SNIFF154=1 BUILD=build-154                   # the sniffer image, needs ESP-IDF v5.5.5 (see below)
```

`espdr-154` finds the image in `firmware/build-154/` by itself (or give `--image FILE`). The firmware build needs the ESP-IDF v5.5.5
toolchain on the path and `IDF_PATH` set, as for the other images; CI builds it in the `espressif/idf:v5.5.5` container with
`make -C firmware images`.

## Live in Wireshark

```sh
espdr-154 extcap-install          # once
```

This puts a small wrapper into Wireshark's personal extcap folder (the path `tshark -G folders` reports, or give `--extcap-dir`;
`espdr-154 extcap-uninstall` removes it). Restart Wireshark, or Capture → Refresh Interfaces. The list then has **ESP32-S3 802.15.4
sniffer (Zigbee, Thread)**:

1. Click the gear icon next to it and choose the channel (the dialog remembers it). Under *Board* and *Receiver*: the serial port (empty:
   found automatically), loading the firmware again, the image, the gain and the detection threshold; and an option to keep frames with
   a bad FCS.
2. Start. The first capture after plugging the board in loads the firmware into its RAM (about 8 s, then the frames start); later
   captures start at once.
3. Stop and start again as often as you like, also on another channel.

**Channel hopping:** choose *All channels (hop)* as the channel. Under *Channel hopping* set which channels to visit (`11-26`, or a list
such as `11,15,20,25`) and the time on each (default 1 s). Every frame keeps the channel it came from: add a column for `wpan-tap.ch_num`,
or filter with `wpan-tap.ch_num == 20`. Changing channel takes about 50 ms, during which nothing is received, and the radio hears one
channel at a time: with 16 channels of 1 s, it listens to each one a sixteenth of the time. Hop to find your network, then capture on
its channel.

Frames arrive with link type 283 (802.15.4 TAP), so every frame shows its channel, a relative signal power and its LQI
(`wpan-tap.ch_num`, `wpan-tap.rss`, `wpan-tap.lqi` in filters and columns). With the network key in Wireshark (below) the Zigbee payloads
are decrypted live.

The firmware loads through the UART bridge if the board has one, otherwise through the native USB port (no buttons on most boards). If
the capture fails, Wireshark shows the reason in a dialog, for example that no board was found.

Wireshark stops an extcap capture by ending the program: on Windows, Wireshark 4.6 and older terminate it outright. The host tools open
the board's port so that this does not reset the chip (a reset would lose the firmware in RAM); without that, every capture after the
first would have to load the firmware again.

On Linux and macOS a pipe into Wireshark works too, without installing anything:

```sh
espdr-154 -c 20 --tap -w - | wireshark -k -i -
```

(not in Windows PowerShell 5.1, whose pipes change binary data.)

## Use from the command line

```sh
espdr-154 -c 20                                      # list the frames of channel 20 on the terminal
espdr-154 -c 20 --tap -w zigbee.pcap                 # into a pcap with channel, power and LQI per frame, until Ctrl-C
espdr-154 -c 20 --tap -w - | wireshark -k -i -       # live in Wireshark through a pipe (Linux, macOS)
espdr-154 extcap-install                             # the board as a capture interface in Wireshark (above)
espdr-154 -c 15 --seconds 60 -w capture.pcap         # 60 s
espdr-154 --hop --seconds 64                         # visit all 16 channels, 1 s each, 4 rounds: which ones carry frames?
espdr-154 --hop 15,20,25 --dwell 2 --tap -w hop.pcap # hop over three channels, 2 s each, into a pcap
espdr-154 dspbench                                   # time the on-chip DSP on its built-in test frame (no radio)
```

The first run loads the firmware into the board's RAM (about 8 s); later runs see that it is running. Options worth knowing:

| Option | Meaning |
|---|---|
| `-c N` | channel 11 to 26 (default 15). Zigbee networks often use 11, 15, 20 or 25; Home Assistant shows yours. |
| `--tap` | pcap link type 283 (802.15.4 TAP) with channel, power and LQI; without it, 195 (802.15.4 with FCS) |
| `--port COM7`, `--native` | the board's native USB port; `--native` loads through it (no UART bridge: on a board that cannot reset itself, hold BOOT and tap RESET first) |
| `--no-load`, `--reload` | never load the firmware / load it even if it runs |
| `--hop [CHANNELS]`, `--dwell S` | hop over all channels, or a list (`11,15,20,25`, `15-20`), `S` seconds each (default 1); at the end, frames per channel |
| `--bad-fcs` | keep frames with a wrong FCS |
| `--keep-aliases` | keep copies of a strong network three channels away (below; dropped by default) |
| `--shift N`, `--fixed-shift` | the smallest scaling (default 15) / no adaptation |
| `-v` | status records too (noise, saturation) |

At the end of a run the tool prints what the chip counted (preambles, frames, FCS failures) and its worst processing time per capture
unit. "search windows skipped" means some units ran out of time and were not searched completely; a few are normal next to strong
signals.

## Aliases: a strong network three channels away

The radio samples 16 MHz around its tuning, and its analog filter lets a strong signal 15 MHz off through, a little weakened. A signal 15
MHz away folds back into the band 1 MHz from the channel centre, and the demodulator decodes it: a 1 MHz offset turns the differential
product by half a turn per chip, which it does not see. So tuned to channel 17 or 23, the board received the frames of a network on 20,
with a good FCS and a channel field of 17 or 23.

Every frame's carrier offset is known from the decoder's phase reference, and the copies give themselves away: on the test board the
network's real frames were at -60 and +20 kHz, their copies at ±935 to 990 kHz. 802.15.4 senders are within about ±200 kHz of each
other, so frames more than 400 kHz off are dropped (the command line says how many; `--keep-aliases` keeps them). The terminal listing
shows each frame's offset.

Not covered: a network 6 or 10 channels away would fold to 2 MHz off, which looks like no offset at all. The channel filter weakens it
much more (its stopband starts at 3 MHz, and the analog filter adds to that); none was seen on the test board.

## Decrypting Zigbee in Wireshark

Zigbee encrypts its payloads with the network key. With the key, Wireshark shows the application traffic (switches, sensor reports).

* **Home Assistant, ZHA:** Settings → Devices & services → Zigbee Home Automation → Configure, download a backup of the network. The JSON
  has `"network_key": {"key": "…"}`: 32 hex digits.
* **Zigbee2MQTT:** `network_key` in `configuration.yaml`.

In Wireshark: Edit → Preferences → Protocols → ZigBee → Pre-configured Keys → add the key, byte order *Normal*. The key and the backup give
full control of your network: keep them out of repositories and shared captures (a capture on its own holds only encrypted payloads).

Only capture networks that are yours or that you may monitor.

## How it fits on the chip

The receiver build of this project already streams the radio's raw samples through both cores in capture units of about 1 ms. The sniffer
replaces the decimator with 802.15.4 processing within the same budget of about 455 000 cycles per core and unit:

| Step (per unit, on the S3's SIMD unit) | Cycles |
|---|---|
| unpack the 10-bit I/Q pairs | 68 000 |
| 20-tap channel filter with the -fs/4 shift folded in, decimate to 4 Msps, block power | 120 000 |
| differential product, adaptive scaling, saturation | 65 000 |
| preamble search behind a lag-64 pre-detector | 15 000 to 30 000 |
| decoder (8 symbol templates, timing tracking, FCS) | up to 45 000 |

Worst unit on the built-in bench: 80 % of the budget on both cores. Every step is integer arithmetic that matches a reference model in
Python bit for bit ([`src/espdr/sniff154.py`](../src/espdr/sniff154.py)); CI checks the C code against the model, and an on-chip test
checks the SIMD code against the plain C code. The design, the measurements and what was tried are in
[research/PLAN-154-SNIFFER.md](research/PLAN-154-SNIFFER.md).
