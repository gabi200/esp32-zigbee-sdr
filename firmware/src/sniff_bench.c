/*
 * Test signal for the sniffer's on-chip test (SN_DSPBENCH): raw capture words as the radio would deliver them.
 * Plain C, also built on the host, where tools/sniff154_selftest.py checks it sample for sample against the
 * reference transmitter src/espdr/phy154.py (amplitude 180, no carrier or clock offset).
 *
 * The frame is O-QPSK with half-sine pulses: even chips on I, odd chips on Q one chip (8 samples) later. The channel
 * sits 4 MHz above the LO, a quarter of the sample rate, so the shift to it is a multiplication by j^p (p the pair
 * index) and stays exact in integers. The radio delivers LO minus RF: the conjugate.
 */
#include "sniff_bench.h"

#include "sniff154_tables.h"

/* Bench-only code runs outside captures: it lives in the free instruction RAM after the vectors (Makefile, .cold_text). */
#ifdef __XTENSA__
#define BENCH_CODE __attribute__((section(".cold_text")))
#else
#define BENCH_CODE
#endif

static uint8_t psdu[SN_BENCH_PSDU];

BENCH_CODE static void make_psdu(void)
{
    for (unsigned k = 0; k + 2 < SN_BENCH_PSDU; k++)
        psdu[k] = (uint8_t)(k * 37u + 11u);
    unsigned crc = 0;
    for (unsigned k = 0; k + 2 < SN_BENCH_PSDU; k++) {
        crc ^= psdu[k];
        for (unsigned b = 0; b < 8; b++)
            crc = crc & 1 ? (crc >> 1) ^ 0x8408u : crc >> 1;
    }
    psdu[SN_BENCH_PSDU - 2] = (uint8_t)crc;
    psdu[SN_BENCH_PSDU - 1] = (uint8_t)(crc >> 8);
}

/* Symbol s of the frame: preamble, SFD 0xA7, PHR, PSDU; low nibble first. */
BENCH_CODE static unsigned symbol_at(unsigned s)
{
    if (s < 8)
        return 0;
    if (s == 8)
        return 7;
    if (s == 9)
        return 0xA;
    if (s == 10)
        return SN_BENCH_PSDU & 15;
    if (s == 11)
        return SN_BENCH_PSDU >> 4;
    unsigned byte = psdu[(s - 12) >> 1];
    return s & 1 ? byte >> 4 : byte & 15;
}

/* +1 or -1 for chip c of the frame, 0 outside it. */
BENCH_CODE static int chip_at(int32_t c)
{
    if (c < 0 || c >= (int32_t)(32u * SN_BENCH_SYMBOLS))
        return 0;
    return (sn_chips[symbol_at((unsigned)c >> 5)] >> (c & 31)) & 1 ? 1 : -1;
}

BENCH_CODE void sn_bench_fill(uint32_t *bank, unsigned ring_first, unsigned n, uint32_t p0, int noise, uint32_t *seed)
{
    make_psdu();
    for (unsigned k = 0; k < n; k++) {
        uint32_t p = p0 + k;
        int32_t i, q;
        if (noise) {
            *seed = *seed * 1664525u + 1013904223u;
            i = (int32_t)((*seed >> 16) % 801u) - 400;
            *seed = *seed * 1664525u + 1013904223u;
            q = (int32_t)((*seed >> 16) % 801u) - 400;
        } else {
            int32_t t = (int32_t)(p - SN_BENCH_FRAME_START), x = t - 8;
            int32_t bi = t >= 0 ? sn_pulse[t & 15] * chip_at(2 * (t >> 4)) : 0;
            int32_t bq = x >= 0 ? sn_pulse[x & 15] * chip_at(2 * (x >> 4) + 1) : 0;
            /* times j^p, then the conjugate */
            switch (p & 3) {
            case 0: i = bi; q = -bq; break;
            case 1: i = -bq; q = -bi; break;
            case 2: i = -bi; q = bq; break;
            default: i = bq; q = bi; break;
            }
        }
        bank[(ring_first + k) & (SN_BENCH_RING - 1)] = ((uint32_t)i & 0x3FFu) | ((uint32_t)q & 0x3FFu) << 10;
    }
}
