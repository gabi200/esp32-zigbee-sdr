/*
 * IEEE 802.15.4 sniffer build (make SNIFF154=1): records over USB Serial/JTAG and its control ops.
 * Design: docs/research/PLAN-154-SNIFFER.md. Host: src/espdr/sniff154_link.py.
 *
 * During ESP_RUN the firmware sends records, little endian, each with a 24-byte header whose twelve halfwords sum
 * to 0xFFFF (16 bits). A record that does not fit the FIFO is dropped whole and counted.
 *
 * Frame record (one per decoded frame, FCS good or bad), followed by the PSDU (FCS included):
 *   hw0     magic 0xE5, 0x54
 *   hw1     PSDU length (bits 0..6) | FCS ok (bit 8) | saturated (bit 10)
 *   hw2-3   pair index of the end of the SFD (u32, 62.5 ns per pair, wraps): the frame's timestamp
 *   hw4     channel | LQI << 8 (LQI: 256 * symbol margin / symbol strength, 0..255)
 *   hw5-6   signal power: (sum of |z|^2) >> 8 over the 128 filter outputs (32 us) holding the end of the SFD
 *   hw7-8   P, the preamble's reference phasor, I and Q (int16); its angle is the carrier offset's phase step over one chip (0.5 us)
 *   hw9     symbols decoded | timing moves << 12
 *   hw10    records dropped so far (saturating)
 *   hw11    checksum
 *
 * Status record (every SN_STATUS_UNITS units, and at the end of a run):
 *   hw0     magic 0xE5, 0x53
 *   hw1-2   unit sequence number
 *   hw3-7   counters since the run began, low 16 bits (they wrap): candidates, preambles confirmed, SFDs, frames,
 *           FCS failures
 *   hw8     noise: the lowest block power of the last unit ((sum of |z|^2) >> 8 over 128 outputs, saturated to 16 bits)
 *   hw9     saturated samples in the last unit (saturating)
 *   hw10    records dropped so far (saturating)
 *   hw11    checksum
 */
#pragma once

#define SN_MAGIC0 0xE5
#define SN_MAGIC_FRAME 0x54
#define SN_MAGIC_STATUS 0x53
#define SN_HEADER_BYTES 24
#define SN_FLAG_FCS_OK 256
#define SN_FLAG_SATURATED 1024
#define SN_STATUS_UNITS 100

/* Control ops (after the NB_* ones). */
#define SN_SET_CHANNEL 34  /* 11..26, written into the records (the host tunes the LO: channel centre - 4 MHz) */
#define SN_SET_SHIFT 35    /* scaling of u, 0..24 (default 15): the smallest shift, raised block by block for strong
                              signals; | SN_SHIFT_FIXED for the same shift everywhere */
#define SN_SHIFT_FIXED 0x100
#define SN_SET_THRESH 36   /* detection threshold 1..32 | minimum S << 8 (default 16 | 64 << 8) */
#define SN_DSPBENCH 37     /* on-chip test, no radio: arg = what (SN_BENCH_*) | core 1 copy (0x100) */
#define SN_BENCH_LANE 0        /* cycles of the lane stage for a unit inside a frame */
#define SN_BENCH_DECODER 1     /* cycles of the decoder (commit step) for that unit */
#define SN_BENCH_FRAMES 2      /* frames with a good FCS found in the three test units (expect 1) */
#define SN_BENCH_CANDIDATES 3  /* candidates in that unit */
#define SN_BENCH_VERIFY 4      /* bytes and candidates that differ between the SIMD and the plain C lane stage */
#define SN_BENCH_LANE_NOISE 5  /* cycles of the lane stage for a unit of strong noise (the most candidates) */
#define SN_BENCH_DECODER_NOISE 6 /* cycles of the decoder for that unit */
#define SN_BENCH_CORE1 0x100

/* Statistics (CTL_STATUS), of the current or last run. */
#define SN_STAT_CANDIDATES 35
#define SN_STAT_CONFIRMED 36
#define SN_STAT_SFD 37
#define SN_STAT_FRAMES 38
#define SN_STAT_FCS_FAIL 39
#define SN_STAT_DROPPED 40     /* records dropped: FIFO full */
#define SN_STAT_ERRORS 41      /* decoder resets after an internal inconsistency (should stay 0) */
#define SN_STAT_COMMIT_MAX 42  /* longest commit step, cycles */
#define SN_STAT_FRAMES_LOST 43 /* frames that ended in one unit beyond SN_FRAMES_PER_FEED */
#define SN_STAT_LANE_MAX0 44   /* longest lane stage of core 0 / core 1, cycles */
#define SN_STAT_LANE_MAX1 45
#define SN_STAT_WAIT_MAX0 46   /* longest wait of core 0 / core 1 for its unit's commit turn, cycles */
#define SN_STAT_WAIT_MAX1 47
#define SN_STAT_WINDOWS_CUT 48 /* search windows (64 symbol starts) skipped because a lane reached its deadline */
#define SN_STAT_COUNT 49
