/*
 * Host harness for src/sniff154.c: feeds a raw 16 Msps stream through four capture banks the way the firmware sees
 * it (ring index running on across banks, unit lengths and slips from a schedule), runs the lane stage on every
 * unit into the slot of its lane (two slots, used alternately, as on the chip) and the decoder on each slot after its
 * lane, and writes everything for tools/sniff154_selftest.py to compare with the reference model.
 *
 *   sniff154_selftest in.u32 schedule.txt out.txt out_u.bin pair_start0 u_shift thresh floor [fixed]
 * schedule.txt: one line per unit, "pairs slip" (pairs: new pairs of the unit; slip: repeated pairs before them).
 */
#include <stdio.h>
#include <stdlib.h>

#include <string.h>

#include "../src/sniff154.h"
#include "../src/sniff_bench.h"

static uint32_t banks[4][SN_RING_PAIRS];
static sn_slot slots[2];
static sn_decoder dec;
static sn_frame frames[4096];
static int8_t ure[SN_MAX_OWN], uim[SN_MAX_OWN];

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "gen")) { /* the on-chip test signal: three units, frame then noise */
        static uint32_t buf[3 * SN_BENCH_UNIT];
        uint32_t seed = 12345;
        FILE *f = fopen(argv[2], "wb");
        if (!f)
            return 2;
        for (int noise = 0; noise < 2; noise++) { /* one unit at a time: the fill wraps at the ring length */
            for (unsigned u = 0; u < 3; u++)
                sn_bench_fill(buf + u * SN_BENCH_UNIT, 0, SN_BENCH_UNIT, u * SN_BENCH_UNIT, noise, &seed);
            fwrite(buf, 4, 3 * SN_BENCH_UNIT, f);
        }
        fclose(f);
        return 0;
    }
    if (argc != 9 && argc != 10) {
        fprintf(stderr, "usage: %s in.u32 schedule.txt out.txt out_u.bin pair_start0 u_shift thresh floor [fixed]\n", argv[0]);
        return 2;
    }
    FILE *in = fopen(argv[1], "rb"), *sch = fopen(argv[2], "r"), *out = fopen(argv[3], "w"), *ou = fopen(argv[4], "wb");
    if (!in || !sch || !out || !ou)
        return 2;
    uint32_t pair_start = (uint32_t)strtoul(argv[5], 0, 10);
    sn_config cfg = {(unsigned)atoi(argv[6]), (unsigned)atoi(argv[7]), (unsigned)atoi(argv[8]),
                     argc > 9 ? (unsigned)atoi(argv[9]) : 0};

    fseek(in, 0, SEEK_END);
    long total = ftell(in) / 4;
    fseek(in, 0, SEEK_SET);
    uint32_t *raw = malloc((size_t)total * 4);
    if (!raw || fread(raw, 4, (size_t)total, in) != (size_t)total)
        return 2;

    sn_decoder_init(&dec, &cfg);
    long start = 0;
    unsigned ring_end = 0, unit = 0, n, slip, nframes = 0;
    while (fscanf(sch, "%u %u", &n, &slip) == 2) {
        if (unit == 0)
            slip = 0;
        if (start + (long)n > total)
            break;
        unsigned b = unit & 3, first = (ring_end - slip) & (SN_RING_PAIRS - 1);
        for (unsigned k = 0; k < slip + n; k++)
            banks[b][(first + k) & (SN_RING_PAIRS - 1)] = raw[start - (long)slip + (long)k];
        sn_slot *s = &slots[unit & 1];
        sn_lane(&cfg, banks[b], banks[(b + 3) & 3], first, slip + n, pair_start, slip, unit != 0, s, 0);
        fprintf(out, "L %u %u %u %u %u %u %u %u %08x%08x", unit, (unsigned)s->g_first, s->n, s->ncand, s->cand_dropped,
                s->saturated, (unsigned)s->block_first, s->nblocks, (unsigned)s->sat_blocks[1],
                (unsigned)s->sat_blocks[0]);
        for (unsigned c = 0; c < s->ncand; c++)
            fprintf(out, " c%u", (unsigned)s->cand[c]);
        for (unsigned k = 0; k < s->nblocks; k++)
            fprintf(out, " p%u", (unsigned)s->power[k]);
        fprintf(out, "\n");
        for (unsigned k = 0; k < s->n && k < SN_MAX_OWN; k++) {
            unsigned off = (s->g_first + k - s->gbase) & SN_GMASK;
            ure[k] = s->re[off & 1][off >> 1];
            uim[k] = s->im[off & 1][off >> 1];
        }
        fwrite(ure, 1, s->n, ou);
        fwrite(uim, 1, s->n, ou);
        if (sn_decoder_feed(&dec, s)) {
            fprintf(out, "E unit %u\n", unit);
            fclose(out);
            return 1;
        }
        for (unsigned f = 0; f < dec.nframes && nframes < 4096; f++)
            frames[nframes++] = dec.frames[f];
        start += n;
        ring_end = (ring_end + n) & (SN_RING_PAIRS - 1);
        pair_start += n;
        unit++;
    }
    for (unsigned f = 0; f < nframes; f++) {
        const sn_frame *fr = &frames[f];
        fprintf(out, "F %u %d %u %d %d %u %u %u %u %d ", fr->length, fr->fcs_ok, (unsigned)fr->g_sfd_end, (int)fr->p_re,
                (int)fr->p_im, (unsigned)fr->margin_sum, (unsigned)fr->best_sum, fr->symbols, fr->timing_moves,
                fr->saturated);
        for (unsigned k = 0; k < fr->length; k++)
            fprintf(out, "%02x", fr->psdu[k]);
        fprintf(out, "\n");
    }
    const sn_stats *s = &dec.stats;
    fprintf(out, "S %u %u %u %u %u %u\n", (unsigned)s->candidates, (unsigned)s->confirmed, (unsigned)s->sfd,
            (unsigned)s->frames, (unsigned)s->fcs_fail, (unsigned)s->bad_length);
    if (s->frames_lost)
        fprintf(out, "E frames lost %u\n", (unsigned)s->frames_lost);
    fclose(out);
    fclose(ou);
    return s->frames_lost ? 1 : 0;
}
