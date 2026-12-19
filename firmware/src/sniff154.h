/*
 * IEEE 802.15.4 sniffer: lane stage and decoder (docs/research/PLAN-154-SNIFFER.md, version 1).
 *
 * Plain 32-bit C, also built on the host, bit-exact with the reference model src/espdr/sniff154.py
 * (tools/sniff154_selftest.py checks it). Rules as for dsp.c: no division, no 64-bit arithmetic, no library calls,
 * so that the core 1 copy never reaches the ROM. Built twice in the firmware, like dsp.c: once for core 0 and once,
 * with SN_CORE1, into core 1's instruction bank (functions get the suffix _core1, and their own scratch buffers).
 *
 * The lane stage of a unit writes u into the unit's slot: the outputs the unit owns, plus SN_PRE outputs before them,
 * recomputed from the previous bank. The decoder reads the slot directly in the unit's commit turn; it never needs u
 * older than 128 outputs before the unit (the reference model keeps 128), so it keeps no copy of its own. A slot
 * belongs to its lane until the commit turn of its unit has ended.
 *
 * Output positions g are 4 Msps sample indices, g = (pair index - 3) / 4, counted modulo 2^30 (the pair index wraps
 * at 2^32). Compare them only through sn_gdiff().
 */
#pragma once

#include <stdint.h>

#define SN_RING_PAIRS 16384u
#define SN_GMASK 0x3FFFFFFFu
#define SN_MAX_OWN 4072u            /* outputs per unit: 16288 / 4 */
#define SN_PRE 192u                 /* outputs before the unit kept in its slot (the search's gate looks back 128) */
#define SN_SLOT_HALF 2240u          /* (SN_PRE + 2 + 127 + SN_MAX_OWN) / 2 (gbase rounded down to a block), plus room
                                       for the last chunk and SIMD over-reads */
#define SN_SHIFT_MAX 24u
#define SN_AGC_HEADROOM 5           /* block shift = bit length of the previous block's power - this (|u| ~ 32..64) */
#define SN_SEARCH_DEADLINE 340000u /* cycles from the lane's start after which its search stops (budget 455 000 per
                                     unit for lane and commit step; the model has no such limit) */
#define SN_GATE 6                   /* pre-detector: a window is searched only if 64 A >= SN_GATE E and A > 0 */
#define SN_SYMBOL 64
#define SN_CANDIDATES_MAX 16u
#define SN_MAX_BLOCKS 40u
#define SN_BLOCK 128u
#define SN_TAIL 128
#define SN_PENDING_MAX 128u
#define SN_FRAMES_PER_FEED 4u

typedef struct {
    unsigned u_shift;               /* scaling of u: the smallest shift, or the only one if fixed (SN_SET_SHIFT) */
    unsigned thresh;                /* detection: |C|_1 * 32 >= thresh * S */
    unsigned floor;                 /* detection: S >= floor */
    unsigned fixed;                 /* 1: every block uses u_shift; 0: the shift follows the previous block's power */
} sn_config;

/* A lane's result for one unit. u at position g is re[g & 1][((g - gbase) & SN_GMASK) >> 1] (gbase is even). */
typedef struct {
    int8_t re[2][SN_SLOT_HALF] __attribute__((aligned(16)));
    int8_t im[2][SN_SLOT_HALF] __attribute__((aligned(16)));
    uint8_t ab[2][SN_SLOT_HALF] __attribute__((aligned(16))); /* |re| + |im|, for the search's running sum S */
    uint32_t gbase;                 /* position of index 0 */
    uint32_t g_valid;               /* first position holding u */
    uint32_t g_first;               /* first position this unit owns */
    unsigned n;                     /* outputs this unit owns */
    uint32_t cand[SN_CANDIDATES_MAX];
    unsigned ncand, cand_dropped, saturated;
    unsigned windows_cut;           /* search windows left out: the lane ran past SN_SEARCH_DEADLINE (SIMD path only) */
    uint32_t block_first;           /* global block index of power[0] */
    unsigned nblocks;
    uint32_t power[SN_MAX_BLOCKS];  /* sum of |z|^2 >> 8 per block of 128 outputs */
    uint32_t sat_blocks[2];         /* bit b (word b >> 5): block block_first + b holds a saturated sample */
} sn_slot;

/*
 * The lane stage for one unit.
 *   cur, prev   capture banks of this unit and of the unit before it (ring indices run on across banks)
 *   first,count ring index of the unit's first pair and its length, slip included
 *   pair_start  global pair index of the first pair after the slip (wraps at 2^32)
 *   slip        pairs at the start that repeat the previous unit's end (skipped)
 *   have_prev   0 for the first unit of a run
 *   idle        optional hook, called every 512 pairs (core 0: the USB pump)
 */
void sn_lane(const sn_config *cfg, const uint32_t *cur, const uint32_t *prev, unsigned first, unsigned count,
             uint32_t pair_start, unsigned slip, int have_prev, sn_slot *out, void (*idle)(void));
void sn_lane_core1(const sn_config *cfg, const uint32_t *cur, const uint32_t *prev, unsigned first, unsigned count,
                   uint32_t pair_start, unsigned slip, int have_prev, sn_slot *out, void (*idle)(void));

typedef struct {
    uint8_t psdu[127];
    unsigned length;
    int fcs_ok, saturated;
    uint32_t g_sfd_end;
    int32_t p_re, p_im;
    uint32_t margin_sum, best_sum;
    unsigned symbols, timing_moves;
    uint32_t power;                 /* block power (sn_slot.power) at the end of the SFD, 0 if not known */
} sn_frame;

enum { SN_SEARCH, SN_SFD, SN_SFD2, SN_PHR, SN_PSDU };

typedef struct {
    uint32_t candidates, confirmed, sfd, frames, fcs_fail, bad_length, frames_lost;
} sn_stats;

typedef struct {
    sn_config cfg;
    const sn_slot *slot;            /* the unit being fed */
    int have_data;
    uint32_t base, end;             /* positions the reference model would keep: base .. end - 1 */
    uint32_t pending[SN_PENDING_MAX];
    unsigned pend_head, pend_count;
    uint8_t sat_blocks[64];         /* by block index & 63 */
    int state;
    uint32_t g0, g_sfd, resume, sfd_power;
    int resume_valid;
    int32_t p_re, p_im;
    unsigned zeros, nnib, length;
    uint8_t nib[2 * 127];
    uint32_t margin_sum, best_sum;
    unsigned nsym, early, late, moves;
    int sat;
    sn_stats stats;
    sn_frame frames[SN_FRAMES_PER_FEED]; /* frames completed by the last feed */
    unsigned nframes;
} sn_decoder;

void sn_decoder_init(sn_decoder *d, const sn_config *cfg);
/* Feeds one lane result, in sequence order. Returns 0, or -1 on an internal inconsistency (a bug). */
int sn_decoder_feed(sn_decoder *d, const sn_slot *s);
int sn_decoder_feed_core1(sn_decoder *d, const sn_slot *s);

static inline int32_t sn_gdiff(uint32_t a, uint32_t b) { return (int32_t)((a - b) << 2) >> 2; }

#ifdef __XTENSA__
/* Set by the on-chip test (SN_DSPBENCH) to run the plain C paths instead of the SIMD ones. */
extern volatile uint32_t sn_scalar_only;
#endif
