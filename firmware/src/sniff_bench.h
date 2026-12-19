/* Test signal for the sniffer's on-chip test; see sniff_bench.c. */
#pragma once

#include <stdint.h>

#define SN_BENCH_RING 16384u
#define SN_BENCH_FRAME_START 1000u  /* pair index of the frame's first sample */
#define SN_BENCH_PSDU 80u           /* PSDU length, FCS included */
#define SN_BENCH_SYMBOLS (12u + 2u * SN_BENCH_PSDU)
#define SN_BENCH_UNIT 16000u        /* pairs per test unit */

/*
 * Writes pairs p0 .. p0 + n - 1 of the test signal into a bank, from ring index ring_first on (wrapping): the frame
 * (noise = 0) or uniform noise of +-400 counts (noise = 1, from *seed).
 */
void sn_bench_fill(uint32_t *bank, unsigned ring_first, unsigned n, uint32_t p0, int noise, uint32_t *seed);
