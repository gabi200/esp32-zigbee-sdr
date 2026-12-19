# Zigbee and Thread receiver (`espdr-154`)

An ESP32-S3 board becomes a receiver for IEEE 802.15.4 at 2.4 GHz, the radio layer under **Zigbee** and **Thread**. The chip's
Wi-Fi radio has no 802.15.4 mode; this firmware takes its raw I/Q stream instead (16 Msps, the same trick as the rest of this project) and
demodulates O-QPSK in software on the chip: channel filter, chip-rate differential detection, preamble search, symbol decisions, frame
check. The board sends each decoded frame over USB; `espdr-154` writes them to a pcap that Wireshark reads, or pipes them into Wireshark
live.

It only listens. The firmware contains no transmit code at all (CI checks the image for it).

```
2.4 GHz ──► ESP32-S3 radio, raw I/Q 16 Msps ──► filter, 4 Msps ──► u = z·z*(1 chip) ──► preamble gate + search
                                                                                         │
                       USB ◄── frame records ◄── FCS check ◄── 802.15.4 decoder ◄────────┘
                        │
                        └──► espdr-154 ──► pcap / Wireshark (link type 195 or 283 with channel, power, LQI)
```

## What it does today

* All 16 channels (11 to 26), one at a time.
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

## Use

```sh
espdr-154 -c 20                                      # list the frames of channel 20 on the terminal
espdr-154 -c 20 --tap -w zigbee.pcap                 # into a pcap with channel, power and LQI per frame, until Ctrl-C
espdr-154 -c 20 --tap -w - | wireshark -k -i -       # live in Wireshark
espdr-154 -c 15 --seconds 60 -w capture.pcap         # 60 s
espdr-154 dspbench                                   # time the on-chip DSP on its built-in test frame (no radio)
```

The first run loads the firmware into the board's RAM (about 8 s); later runs see that it is running. Options worth knowing:

| Option | Meaning |
|---|---|
| `-c N` | channel 11 to 26 (default 15). Zigbee networks often use 11, 15, 20 or 25; Home Assistant shows yours. |
| `--tap` | pcap link type 283 (802.15.4 TAP) with channel, power and LQI; without it, 195 (802.15.4 with FCS) |
| `--port COM7`, `--native` | the board's native USB port; `--native` loads through it (no UART bridge: on a board that cannot reset itself, hold BOOT and tap RESET first) |
| `--no-load`, `--reload` | never load the firmware / load it even if it runs |
| `--bad-fcs` | keep frames with a wrong FCS |
| `--shift N`, `--fixed-shift` | the smallest scaling (default 15) / no adaptation |
| `-v` | status records too (noise, saturation) |

At the end of a run the tool prints what the chip counted (preambles, frames, FCS failures) and its worst processing time per capture
unit. "search windows skipped" means some units ran out of time and were not searched completely; a few are normal next to strong
signals.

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
