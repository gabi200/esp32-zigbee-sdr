# Plan: an IEEE 802.15.4 (Thread / Zigbee) sniffer on the receiver

Status: design; **M0's software part is done** (fixed-point model, generator, tests: see "M0 results"), the passband sweep is not. Nothing runs on the chip yet. Every cycle and
byte count below is an **estimate** until a bench op replaces it with a measurement. The design was brainstormed and cross-critiqued by two models from different providers; the
result and the rejected alternatives are at the end.

Goal: receive 802.15.4 frames at 2.4 GHz (O-QPSK with half-sine shaping, 2 Mchip/s, 32 chips per symbol, 250 kbit/s, channels 11 to 26 = 2405 to 2480 MHz), check the FCS on
the chip, and send whole frames to the host, which writes pcap for Wireshark. Receive only: no ACKs and no transmission, so none of the timing limits that rule out a Thread router
apply. Latency of milliseconds is fine.

Non-goals: transmitting, ACKs, more than one channel at a time, decryption on the chip (Wireshark decrypts Thread with the network key).

## Why it fits this firmware

* The raw stream (16 Msps, 10-bit I/Q) is wide enough for a 2 Mchip/s signal; the analog filter can be set to 20 MHz (`ESP_SET_WIDTH`).
* The output is tiny: at most 31 kB/s of frames against 870 kB/s of USB.
* The capture loop (`capture.c`) keeps its structure; the sniffer build makes a few small, listed changes to it (slip bookkeeping, and a controlled stop for snapshots). The signal
  processing replaces what `stream_unit()` does with a unit (`firmware/src/stream.c`).
* `stream_unit()` already gives an ordered, serial point: lanes commit their units strictly in sequence (`q.commit_seq`), alternating cores. A stateful decoder can run there.

## Budgets this design must respect (from the code, not estimates)

| Budget | Value | Source |
|---|---|---|
| Cycles per unit per lane | **~455 000** (two periods of the shortest unit, 15 360 pairs, minus the capture bookkeeping), not 480 000 | `LINK_MIN_PAIRS` in `protocol/link.h` |
| One commit step | must stay under one unit period (~230 000 cycles), or the other lane waits | `stream.c` |
| `.bss` free | **≤ ~19 KB**: the 56 KB work region holds 24 KB of stacks, the 10.5 KB `rom_data` save area (`capture.c:479`), the PHY calibration record (~1.9 KB, `radio.c`), `ring`, the radio settings and the PHY library's own `.bss`, besides the stream's buffers | `memory.ld`, `board.h`, `radio.c` |
| `.data`/`.rodata` | 8 KB, shared with what exists | `memory.ld` |
| Core 1 code | **~16 KB**: the narrowband link puts the vectors at `0x4037C000` inside core 1's bank | `Makefile` |
| Core 1 rules | no ROM calls: no division, no 64-bit arithmetic, no compiler-inserted `memcpy`/`memset` | internals.md |

## Pipeline (version 1: non-coherent)

```
 16 Msps pairs (bank)                                      per lane, stateless, both cores in parallel
   │ unpack 10-bit I/Q; conjugate (raw I+jQ is LO minus RF); shift by −fs/4 (1, −j, −1, +j by global index mod 4)
   │ channel FIR, ~20 taps, decimate by 4  ──►  4 Msps complex int16, 2 samples per chip
   │ differential product  u[n] = z[n] · conj(z[n-2])        (lag 2 = one chip)
   │ sliding preamble search on u: correlate with symbol 0's template, report candidates
   ▼
 u[n] (int8, per unit) + preamble candidates
   │                                                         at commit time, in unit order, stateful
   │ SFD search near candidates, sample phase choice, reference phase P from the preamble
   │ per symbol: 8 correlations of u against symbol 0's template shifted by 0, 4, …, 28 chips,
   │            projected on conj(P): largest |.| picks the shift, its sign picks bit 3
   │ PHR → length, PSDU bytes, CRC-16 (the 802.15.4 FCS)
   ▼
 frame record → byte FIFO → USB
```

### 1. Lane stage (stateless, per unit, as `dsp_unit` is now)

* **Tuning.** LO = channel centre − 4 MHz (low IF). **The raw samples are LO minus RF** (internals.md, "The sideband"), so the channel sits at −4 MHz in the raw stream and at
  +4 MHz after conjugation. Conjugate first, then shift by **−fs/4** (multiply by 1, −j, −1, +j): the channel lands at 0 Hz, and the LO feedthrough, the DC offset and the 1/f
  noise land at −4 MHz, where the channel filter removes them. Without the conjugation the same shift would move the channel to −8 MHz and tune to the image 8 MHz away; the
  host model and a tone test on the chip check the direction. **Precondition:** the dump's passband out to ±5.5 MHz has never been measured; sweep it with the Pluto before committing to the low IF (fallback:
  LO at the channel centre with a DC notch).
* **Channel 18 spur.** The spur at 2440.000 MHz is a fixed RF line (the crystal's 61st harmonic), and 2440 MHz *is* channel 18's centre, so it stays in the middle of the channel
  whatever the LO. Its baseband frequency is a fixed ratio of the crystal (the LO, the ADC clock and the spur all derive from it), so it is known exactly from the PLL word: a few
  hundred Hz from 0 after the shift, independent of the crystal's error. On channel 18 only, the lane cancels it: project each 512-pair block onto the known complex exponential
  (one table-driven multiply-accumulate per filter output) and subtract it. Until that is measured to work, channel 18 is marked "degraded" in the tool and not used in the gates.
* **Global phase.** Unit lengths (15 360 to 16 288 pairs) are not multiples of 4. The fs/4 shift (`index mod 4`) and the decimation phase are therefore taken from the global pair
  index `pair_start` of the unit, exactly as `dsp_geom()` does for the narrowband decimator, never from the unit-local index; otherwise most unit joins would jump the mixer phase by
  90° to 270° and the sample timing by 1 to 3 pairs. The host model (M0) and the host-built C (M1) test units of random length and start phase for this.
* **Channel filter.** Low-pass, pass ±1.2 MHz, stop from ±2.8 MHz, decimate 16 → 4 Msps. Same SIMD technique as the stage-2 FIR (`ee.vmulas.s16.accx`, taps emitted in shifted rows,
  `design_taps.py` gets a new `DESIGNS` entry). The blocks are aligned to the global pair index (`pair_idx mod 4 == 0` at each output), so every output window starts at sample
  offset 0 or 4 within an aligned 8-sample vector. About 20 taps: then every window spans 3 aligned vectors (offset 4: samples 4..23). A 16-tap filter would still need 3 vectors at
  offset 4 (20 instead of 24 `vmulas` per block); only 12 taps or fewer fit in 2. That is 4 complex outputs per 16-pair block ×
  2 channels × 3 vectors = **24 `vmulas` per block, 50 % more than today's stage 1 (16)**. The fs/4 shift saves nothing here: on complex input every shifted sample still has a
  real and an imaginary part, so folding it into the taps leaves 40 real products per complex output (and an even/odd split would need 4 vectors instead of 3). **Estimate: 220 000
  to 300 000 cycles per unit** including the unpack (today's stage 1 costs ~250 cycles per block for 16 `vmulas`).
* **Differential product.** `u[n] = z[n] · conj(z[n−2])`: for MSK-like O-QPSK the phase moves by ±π/2 per chip, so `u` is `j · A² · d · e^{j·2π·Δf·Tc}` with `d = ±1` the chip
  transition. A carrier offset only rotates every `u` by the same angle. 4072 complex multiplies per unit: **estimate 15 000 to 25 000 cycles**.
* **Fixed scaling, not per unit.** `u` is quadratic in the signal, so it is reduced to int8 with **one shift for the whole run** (`SN_SET_SHIFT`, chosen by the host from the gain
  like `NB_SET_OUTSHIFT`) and saturated, never with a shift picked from each unit's peak: a peak shift cannot be known before the unit's earlier blocks are quantised, differs between
  adjacent units (which breaks symbols across the join and `P`), lifts empty units to full scale (which breaks a fixed threshold), and lets one Wi-Fi burst crush a frame in the
  same unit. Saturation keeps the sign; the correlator tolerates that much better than a lost sign. **Saturation is by magnitude, not per component**: clamping I and Q
  separately would pull the angle of `u` towards ±45°/±135° and bias the carrier offset derived from `P`, so a sample whose larger component exceeds the range is scaled down with
  a shift on both components (a cheap approximation of keeping the angle). The lane counts saturated samples per block and the record carries a "saturated" flag. Per 512-pair block
  the lane also stores the power sum of `z` (32 values of 32 bits per unit) for RSSI, since `z` itself is not kept.
* **Layout of `u`.** The template correlation on `ee.vmulas.s8.accx` (16 contiguous int8 lanes) needs consecutive chips contiguous, so `u` is stored planar: four arrays (even
  phase real, even imaginary, odd real, odd imaginary), each 1018 bytes per unit.
* **Preamble search in the lane.** Slide symbol 0's 31-value template over `u` (plus 64 samples of history from the previous bank), on both sample phases. The detection statistic is
  **normalised**: `|Σ d_k u_k|` compared with a fraction (`SN_SET_THRESH`) of `Σ (|Re u_k| + |Im u_k|)` over the same window, plus a small absolute floor so that empty noise does not
  trigger. With a fixed shift and a fixed absolute threshold, a strong Wi-Fi burst or a strong payload would exceed the threshold on almost every sample. Only local maxima are
  reported (one candidate per symbol period at most), and the per-lane list is capped (16 per unit) with an overflow counter, so a flood can neither overrun the list nor the commit
  step. No state is needed, it keeps the serial commit step short, and core 1 has the spare cycles. **Estimate: 50 000 to 100 000 cycles** (to be measured).
* **Lane total: ~285 000 to 425 000 cycles.** The commit step runs on the same core within the same budget (below), so the sum is what counts: see "Cycle budget".
* **Blocked, not buffered.** The lane runs in blocks of 512 input pairs (calling the `idle` hook on core 0 per block, as now) and keeps only `u` as int8: 4072 × 2 bytes = 8 KB per unit
  at most. A lane finishes its whole unit before its commit turn, so each slot really holds a whole unit: two slots = 16 KB. See "Memory".

### 2. Decoder stage (stateful, runs inside the commit turn)

The decoder runs inside `stream_unit()`'s commit turn on whichever core holds it, with its state in shared `.bss` (internal SRAM is uncached, so the existing `memory_barrier()` is
enough). One copy of its code goes into each core's bank, like `dsp.c`. **Inside the turn it may only touch its own unit's slot and the shared state, never the previous capture bank:**
the other lane releases that bank as soon as it has committed.

State machine per run:

| State | Input | Action | Next |
|---|---|---|---|
| `SEARCH` | candidate from a lane (position, sample phase) | confirm ≥ 4 symbol-0 correlations in a row; start `P = Σ C_0` in int32 (its angle is π/2 + 2π·Δf·Tc, i.e. the carrier offset; 10 symbols × 31 × 128 overflows int16) | `SFD` or `SEARCH` |
| `SFD` | next symbols | keep consuming symbol 0 (adding to `P`) for up to 10 preamble symbols in all, while watching for the pair 7, A; anything else, or more than 10 zeros: give up | `PHR` or `SEARCH` |
| `PHR` | 2 symbols | 7-bit length L; L < 5 or L > 127: drop | `PSDU` |
| `PSDU` | 2·L symbols | decide each symbol, update `P` slowly (drift), track timing | `DONE` |
| `DONE` | — | CRC-16, build the record, queue it | `SEARCH` |

* **Symbol decision.** In the differential domain symbols 1..7 are symbol 0 shifted cyclically by 4, 8, … 28 chips, and symbols 8..15 are the exact negation of symbols 0..7 (inverting
  every odd chip flips every transition; checked numerically against the chip table). So 8 correlations per symbol over 31 values (the first transition depends on the previous
  symbol and is left out), each projected onto `conj(P)`: the largest magnitude picks the shift, its sign picks bit 3. No NCO and no carrier loop; the magnitude does not depend on the
  carrier offset within about ±250 kHz.
* **Symbol 0 is not balanced** (18 positive and 14 negative transitions). That does not matter here because `P` is formed by correlating against the known template, not by
  averaging `u`. It does matter for any estimator that averages (see version 2).
* **Timing.** For each symbol also evaluate the correlations one sample early and late (±250 ns) and move when a neighbour wins consistently. With ±40 ppm at the sender and our
  crystal the drift over the longest frame is about half a chip.
* **Cost.** 8 correlations × 3 timing positions × 31 values per symbol, 62.5 symbols per ms, on SIMD: **estimate 30 000 to 60 000 cycles per unit** while a frame is on the air, a few
  thousand otherwise (confirming candidates). Well inside the ~230 000-cycle limit of one commit step.
* **A frame across units, in every state.** All of `SEARCH` (a confirmed run of zeros), `SFD`, `PHR` and `PSDU` carry over a unit boundary: the state, `P`, the timing and the symbol
  position are in the shared state, and the decoder keeps the last 128 samples of `u` so a symbol split across the boundary still correlates. Preamble, SFD and PHR take 12 symbols
  (192 µs), so about a fifth of all frames start their header near a join; M1 tests headers placed at every offset across a join.
* **Slip.** `capture.c` knows how early a unit started (`(ring.start[b] − first) & RING_MASK`, at most 8 pairs). In the sniffer build it passes that to the stream code, the lane
  skips those pairs, and `capture.c` advances `ring.pair_start[next]` by `count − slip` so the global phase stays right; the `dsp_outputs()` call next to it is replaced by the
  sniffer's own bookkeeping. If the slipped pairs are the duplicated burst that `capture.c` describes, skipping them leaves no timing error at all. If they are not, the result is a
  jump of up to one chip (2 samples), which the ±1-sample timing tracker cannot follow: that frame is lost. Count frames that contain a slip; the snapshots will show which case occurs.
* **No ROM on core 1, also in `DONE`.** The record can be finished on either core, so it uses no division, no floating point and no 64-bit helpers: LQI from the sum of the winning
  margins shifted by the nearest power of two of the symbol count (`nsau`) and a 32-entry reciprocal table; RSSI as the power sum of the frame's blocks reduced to a log with `nsau` and
  a 16-entry table; the carrier offset is **not** converted on the chip: the record carries `P` (the int32 sum shifted down to two int16 with `nsau`) and the host computes the angle.

## Cycle budget (per core, per unit it owns)

The commit step runs inside `stream_unit()` on the same core and inside the same ~455 000 cycles as that core's lane stage:

| Step | Estimate |
|---|---|
| unpack, conjugate, fs/4, 20-tap filter | 220 000 to 300 000 |
| channel 18 spur cancellation (channel 18 only) | 10 000 to 20 000 |
| differential product, fixed scaling, block power | 15 000 to 25 000 |
| preamble search | 50 000 to 100 000 |
| commit step (frame on the air) | 30 000 to 60 000 |
| **total** | **315 000 to 505 000 (69 to 111 %)** |

The upper end does not fit. Reductions to evaluate, each with its cost in sensitivity or selectivity measured on the M0 model before it is chosen, and its cycles measured by the
bench op:

* **Filter structure.** A two-stage chain: a half-band filter to 8 Msps (every other tap is zero, so roughly half the products) followed by a short filter to 4 Msps; or a
  quarter-band (Nyquist-4) design in which every fourth tap is zero; or a 16-tap filter that spans 2 aligned vectors (16 instead of 24 `vmulas` per block, with less selectivity
  against the neighbouring channels).
* **Preamble detector.** A running lag-64 (one symbol) autocorrelation of `u`, `Σ u[n] · conj(u[n−64])` over a window of a few symbols, is updated with one complex multiply and an
  add and subtract per sample on **both** sample phases (≈ 15 000 to 25 000 cycles instead of 50 000 to 100 000), does not depend on the carrier offset, and is followed by the full
  template correlation only around its peaks. Its loss against the full correlation at low SNR (noise multiplied by noise) must be quantified on the model.
* **Not** searching only every second sample: at 2 samples per chip that searches one sampling phase, and when the sender's chip boundary falls on the other phase, `u` taken at the
  half-chip point loses its sign on the 14 of 31 transitions of symbol 0 where the chip direction reverses: the correlation drops from 31 to 17 (−5.2 dB).

The M2 gate is on the **sum**, worst unit, on both cores.

## Version 2: coherent upgrade (same front end, decoder swapped)

Version 1 loses about 2 to 3 dB against coherent detection, which matters on a Wi-Fi-class front end. Version 2 keeps the lanes and replaces the decision:

* Estimate the carrier offset from the preamble in two steps, **after removing symbol 0's known pattern** (multiply by the template). Without that removal, symbol 0's imbalance
  (18 transitions one way, 14 the other) biases a short-lag estimate by tens to hundreds of kHz depending on the lag and the averaging, far beyond the ±31 kHz range of the fine
  estimate, which then picks the wrong value every time (the model quantifies it). Coarse: lag of one chip.
  Fine: lag of one symbol (16 µs), ambiguous by 62.5 kHz, resolved by the coarse value.
* Derotate with a 256-entry sin/cos table and correlate the samples (not `u`) per symbol against the 8 shifted templates, I and Q parts sharing partial sums. Non-coherent per symbol
  after derotation gets within about 1 dB of fully coherent without a carrier loop; a decision-directed phase loop can come later.
* Needs the complex samples instead of `u` (same 16 KB) and a little more state; the stacks (16 KB core 0, 8 KB core 1, in a firmware without interrupts) are the place to find
  room if needed, after measuring their real use.

## Memory

| Item | Where | Size |
|---|---|---|
| FIR taps (shifted rows), symbol template, CRC table, small log and reciprocal tables, spur table | `.data` | ~1.5 KB |
| `u` slots, one per lane | `.bss` | 2 × 8 KB = 16 KB |
| per-lane block buffers | `.bss` | 2 × ~1 KB |
| block power sums, one set per lane | `.bss` | 2 × 128 B |
| decoder state (incl. 128-sample tail) | `.bss` | ~1 KB |
| frame FIFO (replaces the 12 KB I/Q FIFO) | `.bss` | 2 KB (holds 13 longest frames) |
| I/Q `staging[2][…]` | removed in this build | −4 KB |

Total new `.bss` about 21.5 KB against **at most ~19 KB** free once the 12 KB FIFO and the 4 KB staging buffers are gone: **it does not link as it stands.** The room has to come
from the stacks (16 KB for core 0 and 8 KB for core 1, in a firmware without interrupts and without deep recursion). Step 1 of M1, before any DSP code: fill both stacks with a
pattern, run the receiver and the bench ops, read the high-water marks, and shrink the stacks to the measured use plus a stated margin (target: free 6 KB or more). The `u` slots
cannot shrink instead: a lane finishes its whole unit before its commit turn. If the stacks do not give enough, the fallback is to store `u` at 4 bits (two per byte, −8 KB),
which the host model must show costs less than 0.5 dB.

## Build and protocol

* **A separate image**, like the receiver and the transmitter: `make SNIFF154=1` → `build-154`, `-DESPDR_SNIFF154=1`. **`SNIFF154=1` implies `NARROWBAND=1`** (and `TX=0`): it
  needs the narrowband build's flash-boot vector placement, its 16 Msps / 20 MHz radio defaults and its USB run mode. New `firmware/src/sniff154.c` (lane stage and decoder,
  compiled twice like `dsp.c`); `stream.c` calls it instead of `dsp_unit`. Changes to `capture.c`: the slip bookkeeping (above) and the snapshot stop (Tests). CI builds the image and
  checks it contains no transmit code.
* **Build identification.** A new bit `CTL_BUILD_SNIFF154` in `CTL_INFO`'s build flags (`protocol/control.h`, set in `main.c`), so that `espdr-154` and `espdr-rx` can tell
  `build-154` from `build-rx` and load the right image.
* **USB flush, without blocking.** `stream_pump()` sends only full 64-byte packets (`stream.c:169`). Frame records are short and rare, so the sniffer build must also flush a
  partial packet when the FIFO has been idle for a while (e.g. 1 ms). Today's short-packet path (`usb_send_packet()` for `n < 64`) checks for one free byte and then waits per
  byte, which is only safe in `stream_finish()` after the capture has stopped. During a run the partial flush must gate on `SERIAL_IN_EMPTY` like the 64-byte path, so that writing
  `n` bytes and `WR_DONE` can never block core 0 into a late bank switch.
* **New control ops** (`firmware/protocol/sniff154_link.h`, numbered after the NB_* ones): `SN_SET_CHANNEL` (11..26, sets the LO to centre − 4 MHz and, on 18, the spur
  frequency), `SN_SET_SHIFT` (the fixed scaling of `u`), `SN_SET_THRESH`, `SN_SNAPSHOT` (see tests), `SN_DSPBENCH`. Gain and width use the existing `ESP_SET_*`; `ESP_RUN` starts a run. Changing the channel means stopping the run (a host byte stops it).
* **Stats:** candidates, SFDs found, frames, FCS failures, frames with a slip, records dropped.
* **Frame record** (little endian; dropped whole if it does not fit; checksum over the header):

```
 hw0    magic 0xE5, 0x54
 hw1    PSDU length (bits 0..6) | FCS ok (bit 8) | slip in frame (bit 9) | saturated (bit 10)
 hw2-3  global pair index of the SFD end (u32, 62.5 ns, wraps)
 hw4    channel | LQI << 8
 hw5    RSSI (raw log)
 hw6-7  P: the preamble's reference phasor, I and Q (int16 each); the host turns its angle into the carrier offset
 hw8    records dropped so far (saturating)
 hw9    checksum: the 16-bit sum of the ten halfwords is 0xFFFF
 payload: the PSDU, FCS included
```

  Plus a status record every 100 ms (counters, noise floor), so the host can tell a quiet channel from a dead link.

## Host

* `espdr-154 -c 15 -w capture.pcap`, or `-w -` for `espdr-154 -c 15 -w - | wireshark -k -i -`. Loads the image like the other tools.
  Built: `src/espdr/sniff154_link.py` (record parser, pcap writer, `dspbench`, `--selftest`).
* pcap with link type 283 (IEEE 802.15.4 TAP: channel, RSSI, LQI) or 195 (802.15.4 with FCS). Timestamps from the pair index, anchored to the host clock at the start.
* A channel scan is a host loop over `SN_SET_CHANNEL` and short runs; no firmware support needed.
* `sim.py` gets an 802.15.4 frame source so `--selftest` covers the record parser without hardware.

## Tests

* **Frame generator (host).** 802.15.4 PHY exactly per the standard, with impairments: carrier offset up to ±150 kHz, clock error ±50 ppm, noise, a DC term, the channel 18 spur,
  clipping, random unit lengths (15 360 to 16 288 pairs) and slips of up to 8 pairs, frames placed across unit and lane boundaries.
* **Bit-exact C on the host.** `sniff154.c` built natively (as `dsp_selftest.c`), fed the generated units in the lanes' alternating order, must produce exactly the frames of an
  independent numpy model of the same fixed-point chain.
* **`SN_DSPBENCH` on the chip.** Synthetic raw units written into banks 0..2, the full lane and decoder run on them; cycles per unit and a bit-exact comparison with the host, SIMD
  against plain C, both core copies. It runs the core 1 copy from core 0, so it does not exercise the core 1 slip: live runs still have to.
* **Raw snapshots (`SN_SNAPSHOT`).** The goal is the four units `U .. U+3`, where `U` is the unit in which the preamble was detected. Four units are ~3.84 ms (a unit is switched
  after 15 360 pairs), less than the longest frame (4.256 ms), so **a snapshot holds frames up to roughly 85 to 110 PSDU bytes**, depending on where in `U` the preamble lands. That is
  enough for regression vectors; longer frames are tested with the generator. The writer must stop at the end of the absolute unit sequence **`stop_seq = U + 3`**, not "N units
  after the trigger": the trigger is only known when unit `U` has been processed, which can be while `U + 2` is already being captured. The lane stage of `U` requests the stop as
  soon as its preamble search fires (before its commit turn, to win time). If the capture has already passed `U + 3` by then, stop at the next unit and mark the snapshot partial.
  Changes to `capture.c` in the sniffer build:
  1. **two trigger fields, one per lane**, each written only by its own lane; the effective `stop_seq` is the smaller valid one, so a later candidate in `U + 1` can never move the
     stop to `U + 4` (which would let `U + 3` write sentinels into the bank of `U`);
  2. **either lane** may end the run when its `sequence == stop_seq` (today only lane 1, the odd sequence numbers, evaluates `last` and stops the writer);
  3. the lane that owns `stop_seq` skips `fill_sentinels()` into the next bank (today step 1 of every unit overwrites 1536 pairs of the next bank, the bank of `U`);
  4. a hook in `capture_run()` **before** `rom_data` is restored, which uploads bank 3 with register-only USB writes (bank 3 holds the ROM's working memory during the run);
     the other banks follow after the restore (64 KB each, ~75 ms each over USB; 32-bit reads only).
  Each bank goes up with its unit's metadata (`sequence`, `first`, `count`, `pair_start`, slip), because a bank also holds stale samples of the unit four before it outside the unit's
  range, and the host needs the metadata to rebuild the continuous sample stream. These real units, with the real front end's faults, become regression vectors for host replay
  and CI.
* **Optional debug mode:** a burst I/Q stream (4 Msps, 4-bit block floating point, only around preamble candidates) for a floating-point reference decoder on the host. Up to
  about 20 % airtime fits through USB. A development aid, not the product.

## Milestones and gates

| | Work | Gate |
|---|---|---|
| **M0** | passband sweep to ±5.5 MHz (Pluto); numpy model of the fixed-point chain and the decoder; frame generator | low IF confirmed (or fallback chosen); model decodes; packet error rate vs SNR within ~3 dB of non-coherent theory; ±150 kHz and ±50 ppm survive |
| **M1** | stack high-water marks and trimming first; then `sniff154.c` on the host, bit-exact against M0; linker map of the sniffer build | `.bss` fits with ≥ 2 KB margin; identical frames, incl. headers at every offset across a join, units of random length and phase, slips |
| **M2** | on the chip: `SN_DSPBENCH`, then live runs without a signal and with a strong test frame repeated | worst unit, lane **plus** commit step, ≤ 80 % of 455 000 on both cores; 120 s runs without failure codes 7/8 |
| **M3** | over the air: an ESP32-H2/C6 or nRF52840 with OpenThread `ot-cli` pinging on channel 15 (not 18), a reference sniffer next to it; snapshots of real frames | ≥ 95 % of the frames the reference sees, at 1 m, FCS ok; then a range sweep; then channel 18 with the spur cancellation |
| **M4** | `espdr-154`, pcap, Wireshark; a Thread network forming | Wireshark shows the same conversation as the reference sniffer, decrypted |
| **M5** | version 2 decoder | measurable sensitivity gain over version 1 on the same snapshots and over the air |

## M0 results (2026-12-19, model only)

Code: `src/espdr/phy154.py` (frame building, chip table, a continuous-time O-QPSK modulator, impairments, the radio's raw convention, the split into capture units with slips),
`src/espdr/sniff154.py` (the fixed-point lane stage and decoder, integer arithmetic only), `src/espdr/genie154.py` (an ideal coherent receiver given the true timing and offset, for
comparison), `scripts/sniff154/per_curve.py` (packet error rate against SNR), `tests/test_sniff154.py` (36 tests). Not measured on hardware: the passband sweep is still open.

**What the model shows:**

* Frames decode with carrier offsets of ±150 kHz, sender clocks of ±50 ppm, any carrier phase and both sampling phases; the longest frame (127 bytes, five units); headers at
  12 positions across a unit join; slips of 3 to 8 pairs inside a frame; two frames 192 µs apart; a strong frame that saturates `u`; a strong wideband burst in the same unit
  before the preamble. The angle of `P` gives the carrier offset within 10 kHz. 50 ms of noise gives no frame with a valid FCS.
* The lanes' output does not depend on how the stream is cut into units (a test compares a random cut with slips against one unit holding everything), and the decoder never needs
  more than its 128-sample tail (asserted on every unit).
* Every metric of the decoder fits 32 bits (asserted): `m = Re(C·conj(P))` stays below about 2.5 · 10^8.

**Sensitivity** (signal over noise in 2 MHz; 2 MHz is the chip rate, so this is the chip SNR; Eb/N0 is 9 dB higher):

| PER at | 20-byte PSDU | 127-byte PSDU |
|---|---|---|
| model, version 1 | 18.5 % at 3 dB, 4 % at 4 dB, 0 % at 5 dB (200 trials) | 11 % at 4 dB, 0 % at 5 dB (100 trials) |
| ideal coherent receiver (genie) | 18 % at −4 dB, 1 % at −2 dB (100 trials) | — |

So version 1 needs about **6.5 dB more** than an ideal receiver for 1 % PER. Most of that is inherent to differential detection at a chip SNR of 2 to 4 dB: the product of two
noisy samples brings a noise-times-noise term, about 4 to 5 dB at these SNRs, not the 2 to 3 dB the design assumed. A practical coherent receiver (version 2) stays 1 to 2 dB
from the genie, so version 2 is worth roughly 4 to 5 dB. Gate "within ~3 dB of non-coherent theory": met in substance (the loss is the differential detector's own), but the
plan's figure for that loss was wrong and is corrected here.

**Decisions taken while building the model** (they change the design above where they differ):

* Channel filter: 19 taps (`firls`, pass 1.0 MHz, stop 3.0 MHz, stopband weight 10), padded with a leading zero to the 20-tap window; −62 dB or better from 4 to 6 MHz.
  `FIR_SHIFT = 12`, so `z` keeps 3 bits more than the raw samples.
* The templates are derived from the ideal modulator (sign of the one-chip phase step at the chip boundaries), not by hand: symbol 0 has 17 positive and 14 negative steps over the
  31 transitions used.
* `CONFIRM = 2` symbol-0 correlations before the SFD state (not 4): the SFD state accepts zeros up to 10 preamble symbols anyway, and 2 leaves room when the detector fires late on a
  weak preamble.
* Timing tracking with hysteresis: a neighbour must beat the current sampling phase by more than 1/8 on 3 symbols in a row. Without it the tracker oscillated whenever the true
  timing lay a quarter chip between the two samples (both tie).
* Candidate cap: when more than 16 windows pass in a unit, the **strongest** 16 are kept (compared by cross-multiplication, `l1_a · s_b` against `l1_b · s_a`, both factors below
  2^13), not the first 16. With the first 16, noise at low SNR filled the list before the real preamble arrived.
* Saturation is marked by the lane per 128-sample block (a scaled sample no longer sits at ±127, so the decoder cannot see it in the values); the decoder flags frames touching
  such a block.
* LQI: each symbol's best metric and margin are shifted so that the best fits 8 bits before they are summed (the plain sums overflowed 32 bits on long strong frames); the host
  computes LQI ≈ 255 · margin sum / best sum.
* Tried and not adopted: adding the correlations of both sampling phases (about +0.5 dB for twice the correlation cycles).

Still open for M0: the passband sweep to ±5.5 MHz with the Pluto.

## M1 status (2026-12-19)

Done, on the host: `firmware/src/sniff154.c` / `sniff154.h` (lane stage and decoder in plain 32-bit C: no division, no 64-bit arithmetic, no
library calls), `firmware/src/sniff154_tables.h` (filter and templates, generated from the model by `tools/sniff154_tables.py`), and
`tools/sniff154_selftest.c` / `.py`, run in CI. The harness feeds four emulated capture banks with the ring index running on across banks
and the slipped pairs duplicated in the current bank, as on the chip. **The C code is bit-identical to the model in all 15 cases:** every lane
result (u, candidates, dropped candidates, saturation, block power) and every frame field, for three clean frames with offsets, every phase of
the pair index, slips of 2 to 8 pairs, a run across the wrap of the pair index at 2^32 (which found an out-of-bounds block index, fixed),
three low-SNR streams with failed confirmations and FCS errors, 20 ms of noise that overflows the candidate cap, a saturating frame, and frame
headers across a unit join. Two deliberate one-line changes to the C code (a timing constant, a rounding detail) each made 7 to 10 of the 15
cases fail, so the comparison is sensitive.

This is the reference version: it keeps a whole unit in static buffers (~50 KB, not reentrant). The firmware version (M2) processes in blocks
per core on the SIMD unit and is checked against this one. Positions count modulo 2^30 (`sn_gdiff()`), so the wrap needs no 64-bit code.

Done later, with ESP-IDF v5.5.5 and a board: stack high-water marks (`CTL_INFO` 4 and 5, every image; the stacks are painted at start-up).
The sniffer link gives core 0 4 KB and core 1 3 KB of stack (a 120 s live run used 1616 and 1472 bytes), leaves out the transmit kernels,
and puts the rarely run plain C paths of the on-chip comparison (`.cold_text`) into the free instruction RAM after the exception vectors.
Image (CI flags): `.text` 64 474 of 65 536, `.core1_text` 15 031 of 16 384, `.data` 5 819, `.bss` 46 864 + 7 168 of stack in the 57 344-byte
work region. The receiver and transmitter images differ from `main` only in `app_main` and `core0_start` (the stack marks).

## M2 results (2026-12-19, on the chip)

The lane stage runs on the SIMD unit (unpack, filter, differential product with its saturation, block power, preamble search, the decoder's
template correlations), checked by `SN_BENCH_VERIFY` against the plain C paths on the same chip: 0 differences on both cores, for the test
frame, strong noise, and that noise at `u_shift` 11, where 87 % of the outputs saturate. `espdr-154 dspbench`, worst unit, lane plus commit
step: **core 0 74 %, core 1 76 % of 455 000** (lane 295 000 / 305 000, commit step 43 000 with a frame in the unit). Gate met.

Three changes to the model were needed on the way, each made in the model first and kept bit-exact:

* **Block power** is (Σ |z|²) >> 8 instead of Σ (|z|² >> 8), so that four multiply-accumulates per 16 outputs compute it (the old form cost
  28 000 cycles per unit). Only the reported power changes.
* **u is rounded to nearest** before the shift instead of rounded down. Rounded down, weak noise became u of 0 and −1 only: a bias that
  repeats every symbol, which opened the gate below in 98 % of the windows of a live run. Rounded, 4 %.
* **A lag-64 pre-detector gates the search** (`gate` in the model, `SN_GATE` = 6): a window of 64 symbol starts is searched only if, over its
  64 u, A = Σ Re(u[x] u*[x − 64]) > 0 and 64 A ≥ 6 E, E = Σ |u[x]|² + |u[x − 64]|². The preamble repeats every symbol, so A ≈ E/2 for it
  whatever the carrier offset; Gaussian noise passes 3.4 % of the windows. It looks back 128 outputs, so a slot now keeps `SN_PRE` = 192
  outputs before its unit. The search went from 232 000 to 28 000 cycles per unit in strong noise. Packet error rate of the model, 20-byte
  PSDU, 300 trials: 0.67 at 2 dB, 0.19 at 3 dB, 0.04 at 4 dB, against 0.70 at 2 dB and 0.04 at 4 dB without the gate (150 trials): no loss
  that this many trials can show. Threshold 8 cost about 0.1 PER at 2 dB.

What the bench does not show, the live runs did: strong signals that saturate u. The saturation (halve both components until they fit) ran
in plain C for every saturated output, and a unit full of a nearby Zigbee network's frames took 597 000 cycles (code 2, late poll). It now
runs on the SIMD unit in steps of 4, 2 and 1 halvings (and 8 when `u_shift` ≤ 11), selected per lane. As a last guard the SIMD search stops
at `SN_SEARCH_DEADLINE`, 340 000 cycles after the lane began, and counts the windows it left out (`SN_STAT_WINDOWS_CUT`); the model has no
such limit, so on the chip this only changes what is found in overloaded units.

Live runs of 120 s with the release image, no failure codes: channel 15 and 25 (no 802.15.4 traffic; 0.07 % and 1.6 % of the search windows
skipped at the deadline), and channel 20.

## Over the air (2026-12-19, before M3)

Channel 20 carries the Zigbee network of the bench's owner. In 120 s the sniffer decoded 97 frames, all with a good FCS (1 FCS failure on the
chip), data frames from two devices to the coordinator, their acknowledgements and a broadcast command. Wireshark decodes the pcap (link type
283) as Zigbee. Worst unit 93 % of 455 000: the frames are strong enough to saturate at the default `u_shift` 15, and units with them hit
the search deadline (10 948 windows skipped in 120 s). M3's comparison against a reference sniffer is still open: it needs a second
802.15.4 radio.

## Adaptive scaling of u (2026-12-19)

The fixed shift missed a third of that network's data frames at 15: its frames saturate, and saturation costs the units time, so their
search ran into the deadline. Captures of 90 s, data frames caught (from the gaps in each device's MAC sequence numbers): 67 % at 15,
93 % at 17, 100 % at 19, but 19 lost weak devices' acks that come 0.2 ms after a strong frame, in the same unit.

Now each block of 128 outputs (32 µs) takes the shift max(`u_shift`, min(24, bit length of the previous block's power − 5)), |u| about 32 to
64 for a steady signal (`block_shifts` in the model, `SN_AGC_HEADROOM`). Only looking backwards keeps u the same in both units that compute
a block; a lane therefore filters one more block before its slot, for its power (`SN_SLOT_HALF` 2240). The first 32 µs of a strong frame
still saturate; a weak frame is scaled finely again one block after a strong one. `SN_SET_SHIFT` sets the smallest shift
(| `SN_SHIFT_FIXED` for the old behaviour, `espdr-154 --fixed-shift`). The model's packet error rate is unchanged (0.60, 0.18, 0.03 at 2, 3,
4 dB), and its near/far test (450 counts, then 60 counts 0.2 ms later) decodes both frames, where a fixed 19 loses the weak one.

Cost: the bench's worst unit is 362 600 cycles, **79.7 %** (core 0; core 1 79 %), at the gate. Live on channel 20, 90 s: 101 frames, all
data frames caught, 0 FCS failures, worst unit 85 %. What is still missed is a sleepy end device's polls (MAC data requests every 250 ms)
whose parent's acks are received: a weak device, a question of sensitivity, not scaling.

Open: the M3 and M4 measurements (reference sniffer, range sweep, channel 18 and its spur, a Thread network); the status record's noise
field reports the quietest block of the last unit only.

## M5 model study (2026-12-20, floating point)

Code: [`scripts/sniff154/v2_float.py`](../../scripts/sniff154/v2_float.py). Detection, confirmation and the preamble/SFD state machine stay
version 1; from the SFD's first symbol on, symbols are decided coherently on `z`.

**Where version 1 loses frames** (20-byte PSDU, 100 trials each): preamble confirmed / SFD found / frame received at 3 dB 98 / 94 / 84 %,
at 2 dB 84 / 75 / 42 %, at 1 dB 53 / 41 / 7 %. Both halves cost: the symbol decisions after the SFD, and detection below about 2 dB.

**Carrier acquisition.** The first attempts failed in instructive ways:

* Fine estimate (lag one symbol, ±31 kHz) on top of the angle of `P` after `CONFIRM` symbols: worse than version 1 at 3 to 4 dB. `P` from
  two symbols is off by more than 31 kHz in about 10 % of frames, the fine step then wraps by 62.5 kHz.
* The same with `P` accumulated over every preamble zero until the SFD: median error 200 to 400 Hz, still about 10 % wrapped.
* Adopted: every preamble zero leaves **8 partial correlations** with symbol 0's waveform, one per 2 µs (8 samples), not derotated
  (±150 kHz turns at most 108° in 2 µs, a magnitude loss below 1.4 dB on each partial). At the SFD: lag 8 between partials (unambiguous to
  ±250 kHz), lag 16 between quarter-symbol sums after derotation, lag 64 between whole symbols. The 10 % of wraps are gone: median
  |error| 140 Hz at 4 dB, 380 Hz at 1 dB, 90th percentile 1.1 kHz at 1 dB; a few outliers above 10 kHz remain (about 1 % of the
  acquisitions, not separated from acquisitions on something other than the frame). Storage: 8 complex sums per zero, at most 12 zeros, under 1 KB,
  and no stored samples.
* Phase: the angle of the derotated preamble correlations; then a second-order decision-directed loop (gains 0.25 and 0.05 per symbol).
  Timing tracking as in version 1, on the coherent metric.

**Waveforms.** The 16 symbol waveforms at 2 samples per chip are taken from the symbol alone (the previous symbol's last Q chip reaches
one chip into the window and is left out): then symbols 8 to 15 are exactly the conjugates of 0 to 7, so 4 real partial sums per waveform
(`Σ zr·rr`, `Σ zi·ri`, `Σ zi·rr`, `Σ zr·ri`) give both. The waveform values are 0, ±sin 45° and ±1 on each component. Leaving the chip out
made no difference in 60 trials at 2, 3 and 10 dB.

**Result** (PER, CFO ±150 kHz, ±50 ppm; v2t12: detection threshold 12 instead of 16 in the lanes and the confirmation):

| PSDU | SNR | v1 | v2 | v2t12 |
|---|---|---|---|---|
| 20 B (150 trials) | 4 dB | 4.0 % | 0.7 % | 1.3 % |
| | 3 dB | 20.7 % | 4.7 % | 1.3 % |
| | 2 dB | 60 % | 24.7 % | 14 % |
| | 1 dB | 94.7 % | 56.7 % | 38.7 % |
| | 0 dB | 100 % | 90.7 % | 69.3 % |
| 127 B (80 trials) | 4 dB | 11.3 % | 0 % | 0 % |
| | 3 dB | 57.5 % | 1.2 % | 1.2 % |
| | 2 dB | 98.8 % | 26.2 % | 17.5 % |
| | 1 dB | 100 % | 61.3 % | 38.7 % |

About **1.5 dB at 10 % PER on short frames and 2 dB on long ones**, more on long frames because version 1's symbol errors add up over the
frame. Less than the 4 to 5 dB estimated under "M0 results": below 2 dB detection, not decoding, now loses most frames (with threshold 12 at
2 dB, 92 % of the preambles reach the SFD and almost all of those decode).

**Detection threshold.** On noise at the level of a 2 dB frame, 20 units: threshold 16 gives 0.4 candidates per unit, 14 gives 1.15, 12 gives
1.45, 10 gives 1.55 (the cap is 16); no SFD at any of them. SFD found at 2 dB: 72, 87, 92, 90 %. The pre-detector does the filtering, so in
the model 12 costs almost nothing; on the air, Wi-Fi and Bluetooth may pass the pre-detector more often. Version 1 alone gains little from
it (its decisions are the limit), so the threshold changes together with version 2, after a live count of candidates per unit.

**Precision of `z`.** Quantising `z` per 128-sample block to 8, 6 or 4 bits (shift from the block's peak) changes nothing at 2 and 3 dB
(100 trials, same frames). That settles the RAM question for the port:

* The decoder needs `z` of the whole unit once a frame runs into it, and a lane cannot know that in advance. `z` at int16 would be 16 KB per
  lane, which does not fit next to the `u` slots.
* Proposed: the lane slot holds `z` at int8 with a shift per 128-sample block (8 KB, the size of today's `u` slot) instead of `u`; the
  lane's preamble search computes `u` block by block into a small scratch buffer (it needs 128 samples of look-back for the pre-detector);
  the decoder computes the few `u` values it needs (confirmation, SFD state) from `z`. That breaks the bit-exactness with version 1's `u`
  (`u` from rounded `z`), so the fixed-point model changes with it, and detection with `u` from int8 `z` has to be checked on the model
  first. The quantisation test above changed only the decoder's input, not the lanes'.

**Cost on the chip, estimated:** per symbol, 64 complex derotations (256-entry table) and 8 waveforms × 64 samples × 4 products, three
times for early, on-time and late: about 6 200 multiply-adds, on the SIMD unit roughly 1 000 to 2 000 cycles. A unit holds about 62 symbols:
under 125 000 cycles in a unit that is all frame. That is too much on top of today's 80 % if it ran in the commit step of one core, so either
early/late is computed only every few symbols, or the decoder's symbols are split between the cores. To measure in M5's port.

Next for M5: a fixed-point model of this decoder (integers throughout, as `sniff154.py`), with `z` at int8 in the lane slot and `u` derived
from it; check detection on it; then the C port and `SN_DSPBENCH` on the chip; then the same frames over the air with both versions.

## Risks

* **CPU**: the estimated sum reaches 111 % at its upper end. M2 settles it; the reductions are listed under "Cycle budget".
* **RAM** does not fit without trimming the stacks: M1 starts with that.
* **Channel 18**: the spur sits in the middle of the channel on any tuning; the cancellation is untested.
* **Strong nearby devices** clip the ADC with the fixed gain (the Wi-Fi AGC is off): a gain setting, or a coarse automatic gain between runs.
* **Wi-Fi on the same frequencies** costs frames. Expected, and the same for any sniffer.
* **Sensitivity**: Wi-Fi-class front end, at least 16 to 20 dB worse than a PlutoSDR on LoRa (README), and version 1 gives up about 6.5 dB against an ideal coherent receiver
  (M0 results), more than the 2 to 3 dB assumed at first. Fine on the desk, not for a building; version 2 matters more than planned.
  Its model gains 1.5 to 2 dB (M5 model study), after which detection is the limit.

## Design review (2026-12-19): what was considered and rejected

Two models proposed designs independently and critiqued each other's anonymously; the claims used above were checked against the code.

| Alternative | Why not |
|---|---|
| All DSP on core 0, core 1 only switches banks (avoids the core 1 slip) | core 0 would need ~500 000 cycles per 2 units for filtering alone, by the measured cost of today's stage 1; the slip costs about one frame per run |
| Two adjacent channels at once (LO between them, conjugate filters) | over the CPU budget; with 16 to 24 taps only 25 to 40 dB between channels; each channel is the other's I/Q image and the image rejection is unmeasured |
| 1-bit discriminator stream to the host, decode there | not a sniffer by itself; hard bits lose the most sensitivity and cannot serve as test data for the soft or coherent decoders (raw snapshots can) |
| Sign-bit (hard) discriminator with Hamming distances (the first version of this plan) | hard decisions and the carrier offset bias cost sensitivity; the complex-differential correlator removes the offset by construction at similar cost |
| Coherent receiver first | its offset estimator and RAM need are the riskiest parts; the non-coherent version on the same front end proves the whole chain first, and the decoder swap is isolated |
