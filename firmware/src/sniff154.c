/*
 * IEEE 802.15.4 sniffer: lane stage and decoder, see sniff154.h. Each step mirrors src/espdr/sniff154.py; the comments
 * name the Python function.
 *
 * Lane stage, per unit, in chunks of 64 pairs (16 outputs):
 *   unpack     the pairs into y1/y2 (int16): the front end's conjugation and -fs/4 shift are folded into the taps
 *              (sn_fir in sniff154_tables.h), so unpacking only has to pick I or Q by the pair's parity
 *   filter     z = 20-tap FIR, every 4th pair (front_end)
 *   u          z[g] * conj(z[g - 2]) >> u_shift, halved until it fits int8 (differential, saturate)
 *   search     normalised correlation with symbol 0 over the unit's positions, best per 64-window, strongest 16 (lane)
 */
#include "sniff154.h"

#include "sniff154_tables.h"

#ifdef SN_CORE1
#define SN(name) name##_core1
#define SN_ATTR __attribute__((section(".core1_text")))
#else
#define SN(name) name
#define SN_ATTR
#endif
#define INLINE static inline __attribute__((always_inline))
#define LOCAL static SN_ATTR __attribute__((noinline))
/* The plain C paths that the firmware runs only in the on-chip comparison (SN_DSPBENCH VERIFY, core 0's copy): kept
 * out of both cores' banks, in the free instruction RAM after the exception vectors (Makefile). */
#if defined(__XTENSA__) && !defined(SN_CORE1)
#define COLD static __attribute__((noinline, section(".cold_text")))
#else
#define COLD static __attribute__((noinline))
#endif

#define U_MAX 127
#define FIR_SHIFT 12
#define CONFIRM 2
#define MAX_ZEROS 10
#define TIMING_RUN 3
#define TIMING_MARGIN 3
#define P_DECAY 3
#define RMASK (SN_RING_PAIRS - 1u)
#define CHUNK 64u                     /* pairs per chunk: 16 outputs */
#define YLEN (16u + CHUNK + 16u)      /* 16 pairs of history, the chunk, SIMD over-read */
#define IDLE_CHUNKS 8u

#if defined(__XTENSA__) && !defined(SN_CORE1)
volatile uint32_t sn_scalar_only;
#endif
#ifdef __XTENSA__
static inline uint32_t ccount(void) { uint32_t c; __asm__ volatile("rsr.ccount %0" : "=a"(c)); return c; }
#endif
#if defined(PROFILE) && defined(__XTENSA__)
extern volatile uint32_t sn_prof[4]; /* cycles per section of the lane stage (make SNIFF154=1 PROFILE=1) */
extern volatile uint32_t sn_prof_max[4]; /* the slowest lane stage: its cycles, those before the search, saturated, cut */
#define cc() ccount()
#define PT(i, e) (sn_prof[i] += (e))
#else
#define cc() 0u
#define PT(i, e) ((void)(e))
#endif

/* ---- lane stage --------------------------------------------------------------------------------------------- */

/* Scratch of this core's copy. Static, not on the stack: see dsp.c. */
static int16_t y1[YLEN] __attribute__((aligned(16))), y2[YLEN] __attribute__((aligned(16)));
static uint32_t gather[CHUNK];

INLINE int32_t sext10(uint32_t v) { return (int32_t)(v << 22) >> 22; }
INLINE int32_t iabs(int32_t v) { return v < 0 ? -v : v; }

INLINE unsigned bit_length(uint32_t v)
{
    unsigned n = 0;
    while (v) {
        v >>= 1;
        n++;
    }
    return n;
}

/* Global pairs p .. p + n - 1 as contiguous words: in place if they are, else gathered. */
INLINE const uint32_t *pairs_at(const uint32_t *cur, const uint32_t *prev, unsigned ring0, uint32_t pair_start,
                                uint32_t p, unsigned n)
{
    int32_t off = (int32_t)(p - pair_start);
    unsigned idx = (ring0 + (unsigned)off) & RMASK;
    if (idx + n <= SN_RING_PAIRS) {
        if (off >= 0)
            return cur + idx;
        if (off + (int32_t)n <= 0)
            return prev + idx;
    }
    for (unsigned k = 0; k < n; k++) {
        int32_t o = off + (int32_t)k;
        unsigned i = (ring0 + (unsigned)o) & RMASK;
        gather[k] = o >= 0 ? cur[i] : prev[i];
    }
    return gather;
}

/* n pairs (n even) into y1/y2 from index `at` (even): y1 = I, y2 = Q at even pairs, swapped at odd ones. */
COLD void unpack_c(const uint32_t *w, unsigned n, unsigned at)
{
    for (unsigned k = 0; k < n; k += 2) {
        uint32_t a = w[k], b = w[k + 1];
        y1[at + k] = (int16_t)sext10(a);
        y2[at + k] = (int16_t)sext10(a >> 10);
        y1[at + k + 1] = (int16_t)sext10(b >> 10);
        y2[at + k + 1] = (int16_t)sext10(b);
    }
}

/* One filter output from the window y[o .. o + 19] (front_end): both rows of sn_fir at offset 0. */
INLINE void fir_c(unsigned o, int32_t *zr, int32_t *zi)
{
    const int16_t *c = sn_fir[0][0], *e = sn_fir[1][0];
    int32_t ar = 0, ai = 0;
    for (unsigned t = 0; t < SN_NTAPS; t++) {
        ar += c[t] * y1[o + t];
        ai += e[t] * y2[o + t];
    }
    *zr = (ar + (1 << (FIR_SHIFT - 1))) >> FIR_SHIFT;
    *zi = (ai + (1 << (FIR_SHIFT - 1))) >> FIR_SHIFT;
}

/* z of a chunk by parity (the chunk's output k has parity k & 1): index 8 + k / 2, and at 7 the chunk before's last. */
typedef struct {
    int16_t r[2][16] __attribute__((aligned(16)));
    int16_t i[2][16] __attribute__((aligned(16)));
} zchunk;

/* Halves both components until the larger magnitude fits (saturate). Returns 1 if it had to. */
INLINE int saturate(int32_t *re, int32_t *im)
{
    int big = 0;
    for (;;) {
        int32_t a = iabs(*re), b = iabs(*im);
        if ((a > b ? a : b) <= U_MAX)
            return big;
        *re >>= 1;
        *im >>= 1;
        big = 1;
    }
}

/* C (re, im) and S of template t (32 entries, the last zero) against u at the 31 positions from index k of one
 * parity's arrays (correlate). */
INLINE void corr_c(const int8_t *t, const int8_t *re, const int8_t *im, int32_t *cr, int32_t *ci, int32_t *s)
{
    int32_t a = 0, b = 0, sum = 0;
    for (unsigned j = 0; j < SN_NT; j++) {
        int32_t x = re[j], y = im[j];
        a += t[j] * x;
        b += t[j] * y;
        sum += iabs(x) + iabs(y);
    }
    *cr = a;
    *ci = b;
    *s = sum;
}

/*
 * The pre-detector of the window of symbol starts wb .. wb + 63 (sniff154.py, gate): over x = wb .. wb + 63, A = sum
 * Re(u[x] conj(u[x - 64])) and E = sum |u[x]|^2 + |u[x - 64]|^2. k is the index of wb in each parity's arrays (a
 * multiple of 16: gbase is a multiple of 32). |u| <= 127 per component, so A and 64 A stay far below 2^31.
 */
INLINE int gate_pass(int32_t a, int32_t e) { return a > 0 && 64 * a >= SN_GATE * e; }

COLD int gate_c(const sn_slot *out, unsigned k)
{
    int32_t a = 0, e = 0;
    for (unsigned p = 0; p < 2; p++)
        for (unsigned j = k; j < k + 32; j++) {
            int32_t ar = out->re[p][j], ai = out->im[p][j], br = out->re[p][j - 32], bi = out->im[p][j - 32];
            a += ar * br + ai * bi;
            e += ar * ar + ai * ai + br * br + bi * bi;
        }
    return gate_pass(a, e);
}

#ifdef __XTENSA__
/*
 * The same steps on the S3's SIMD unit (PIE), same results. GCC never allocates the q registers, so values left in
 * them by one asm statement are still there in the next one of the same function (dsp.c relies on this too).
 */
#ifdef SN_CORE1
#define PIE_ON 1
#else
#define PIE_ON (!sn_scalar_only)
#endif

static const uint16_t odd_lanes[8] __attribute__((aligned(16))) = {0, 0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0, 0xFFFF};

/* unpack_c() for n pairs (rounded up to 16; the words may have any word alignment), as in dsp.c: I and Q into y1
 * and y2, then the odd lanes swapped between them: d = (y1 ^ y2) & odd, y1 ^= d, y2 ^= d. */
LOCAL void unpack_pie(const uint32_t *w, unsigned n, unsigned at)
{
    int16_t *d1 = y1 + at, *d2 = y2 + at;
    const uint16_t *m = odd_lanes;
    const int32_t s22 = 22, s12 = 12;
    for (unsigned k = 0; k < n; k += 16) {
        __asm__ volatile(
            "ee.ld.128.usar.ip q0, %[w], 16\n ee.vld.128.ip q1, %[w], 16\n ee.vld.128.ip q2, %[w], 16\n"
            "ee.vld.128.ip q3, %[w], 16\n ee.vld.128.ip q4, %[w], 0\n"
            "ee.src.q q5, q0, q1\n ee.src.q q6, q1, q2\n ee.src.q q7, q2, q3\n ee.src.q q0, q3, q4\n"
            "ssr %[s22]\n"
            "ee.vsl.32 q1, q5\n ee.vsl.32 q2, q6\n ee.vsl.32 q3, q7\n ee.vsl.32 q4, q0\n"
            "ee.vsr.32 q1, q1\n ee.vsr.32 q2, q2\n ee.vsr.32 q3, q3\n ee.vsr.32 q4, q4\n"
            "ee.vunzip.16 q1, q2\n ee.vunzip.16 q3, q4\n"
            "ee.vst.128.ip q1, %[d1], 16\n ee.vst.128.ip q3, %[d1], -16\n"
            "ssr %[s12]\n"
            "ee.vsl.32 q1, q5\n ee.vsl.32 q2, q6\n ee.vsl.32 q3, q7\n ee.vsl.32 q4, q0\n"
            "ssr %[s22]\n"
            "ee.vsr.32 q1, q1\n ee.vsr.32 q2, q2\n ee.vsr.32 q3, q3\n ee.vsr.32 q4, q4\n"
            "ee.vunzip.16 q1, q2\n ee.vunzip.16 q3, q4\n"
            "ee.vld.128.ip q5, %[d1], 16\n ee.vld.128.ip q6, %[d1], -16\n ee.vld.128.ip q7, %[m], 0\n"
            "ee.xorq q0, q5, q1\n ee.andq q0, q0, q7\n ee.xorq q5, q5, q0\n ee.xorq q1, q1, q0\n"
            "ee.xorq q0, q6, q3\n ee.andq q0, q0, q7\n ee.xorq q6, q6, q0\n ee.xorq q3, q3, q0\n"
            "ee.vst.128.ip q5, %[d1], 16\n ee.vst.128.ip q6, %[d1], 16\n"
            "ee.vst.128.ip q1, %[d2], 16\n ee.vst.128.ip q3, %[d2], 16\n"
            : [w] "+a"(w), [d1] "+a"(d1), [d2] "+a"(d2)
            : [m] "a"(m), [s22] "a"(s22), [s12] "a"(s12)
            : "memory");
    }
}

/* The two rows of the filter for windows at one 16-byte phase (sn_fir offset 0 or 4) into q0..q5. */
INLINE void fir_rows_pie(unsigned phase)
{
    const int16_t *c = sn_fir[0][phase], *e = sn_fir[1][phase];
    __asm__ volatile("ee.vld.128.ip q0, %[c], 16\n ee.vld.128.ip q1, %[c], 16\n ee.vld.128.ip q2, %[c], 16\n"
                     "ee.vld.128.ip q3, %[e], 16\n ee.vld.128.ip q4, %[e], 16\n ee.vld.128.ip q5, %[e], 16\n"
                     : [c] "+a"(c), [e] "+a"(e)
                     :
                     : "memory");
}

/* fir_c() for the aligned windows a (y1) and b (y2), rows in q0..q5. */
INLINE void fir_pie(const int16_t *a, const int16_t *b, int32_t *ar, int32_t *ai)
{
    int32_t r, i;
    __asm__ volatile("ee.zero.accx\n ee.vld.128.ip q6, %[a], 16\n"
                     "ee.vmulas.s16.accx.ld.ip q7, %[a], 16, q6, q0\n"
                     "ee.vmulas.s16.accx.ld.ip q6, %[a], 16, q7, q1\n"
                     "ee.vmulas.s16.accx.ld.ip q7, %[b], 16, q6, q2\n"
                     "rur.accx_0 %[r]\n ee.zero.accx\n"
                     "ee.vmulas.s16.accx.ld.ip q6, %[b], 16, q7, q3\n"
                     "ee.vmulas.s16.accx.ld.ip q7, %[b], 16, q6, q4\n"
                     "ee.vmulas.s16.accx q7, q5\n rur.accx_0 %[i]\n"
                     : [a] "+a"(a), [b] "+a"(b), [r] "=&a"(r), [i] "=&a"(i)
                     :
                     : "memory");
    *ar = (r + (1 << (FIR_SHIFT - 1))) >> FIR_SHIFT;
    *ai = (i + (1 << (FIR_SHIFT - 1))) >> FIR_SHIFT;
}

/*
 * The 8 outputs of one phase of a full chunk, one row at a time: rows (3 vectors) in q0..q2, and the window slides by
 * one vector per output, so each output loads one new vector (into q3..q6 in turn) while it multiplies. fir_c_pie()
 * stores the rounded z_re, fir_e_pie() z_im. The scalar work of each output runs while the multiply-accumulates of the
 * next one are in flight.
 */
#define FROW "ee.vld.128.ip q0, %[row], 16\n ee.vld.128.ip q1, %[row], 16\n ee.vld.128.ip q2, %[row], 0\n" \
             "ee.vld.128.ip q3, %[y], 16\n ee.vld.128.ip q4, %[y], 16\n ee.vld.128.ip q5, %[y], 16\n"
#define FMAC(a, b, c, d) "ee.zero.accx\n ee.vmulas.s16.accx.ld.ip " d ", %[y], 16, " a ", q0\n" \
                         "ee.vmulas.s16.accx " b ", q1\n ee.vmulas.s16.accx " c ", q2\n"
#define FSTORE "addmi %[r], %[r], 2048\n srai %[r], %[r], 12\n s16i %[r], %[z], 0\n addi %[z], %[z], 2\n"
#define FEIGHT(P) FMAC("q3", "q4", "q5", "q6") "rur.accx_0 %[r]\n" \
                  FMAC("q4", "q5", "q6", "q3") P "rur.accx_0 %[r]\n" FMAC("q5", "q6", "q3", "q4") P "rur.accx_0 %[r]\n" \
                  FMAC("q6", "q3", "q4", "q5") P "rur.accx_0 %[r]\n" FMAC("q3", "q4", "q5", "q6") P "rur.accx_0 %[r]\n" \
                  FMAC("q4", "q5", "q6", "q3") P "rur.accx_0 %[r]\n" FMAC("q5", "q6", "q3", "q4") P "rur.accx_0 %[r]\n" \
                  FMAC("q6", "q3", "q4", "q5") P "rur.accx_0 %[r]\n" P

LOCAL void fir8_pie(const int16_t *row, const int16_t *y, int16_t *z)
{
    int32_t r;
    __asm__ volatile(FROW FEIGHT(FSTORE)
                     : [row] "+a"(row), [y] "+a"(y), [z] "+a"(z), [r] "=&a"(r)
                     :
                     : "memory");
}

/* Sum of z_re^2 + z_im^2 over a full chunk's 16 outputs (the 8 of each parity at index 8; below 2^31, see the lane). */
INLINE uint32_t power16_pie(const zchunk *z)
{
    const int16_t *a = &z->r[0][8], *b = &z->i[0][8], *c = &z->r[1][8], *d = &z->i[1][8];
    uint32_t s;
    __asm__ volatile("ee.zero.accx\n ee.vld.128.ip q0, %[a], 0\n ee.vld.128.ip q1, %[b], 0\n"
                     "ee.vld.128.ip q2, %[c], 0\n ee.vmulas.s16.accx q0, q0\n ee.vld.128.ip q3, %[d], 0\n"
                     "ee.vmulas.s16.accx q1, q1\n ee.vmulas.s16.accx q2, q2\n ee.vmulas.s16.accx q3, q3\n"
                     "rur.accx_0 %[s]\n"
                     : [s] "=a"(s)
                     : [a] "a"(a), [b] "a"(b), [c] "a"(c), [d] "a"(d)
                     : "memory");
    return s;
}
#undef FROW
#undef FMAC
#undef FSTORE
#undef FPOWER
#undef FEIGHT

/* A 32-entry template into q6, q7. */
INLINE void template_pie(const int8_t *t)
{
    __asm__ volatile("ee.vld.128.ip q6, %[t], 16\n ee.vld.128.ip q7, %[t], 0\n" : [t] "+a"(t) : : "memory");
}

/* u at re[0..31] and im[0..31] (any alignment) into q3, q4 (re) and q5, q0 (im). */
INLINE void window_pie(const int8_t *re, const int8_t *im)
{
    __asm__ volatile("ee.ld.128.usar.ip q0, %[r], 16\n ee.vld.128.ip q1, %[r], 16\n ee.vld.128.ip q2, %[r], 0\n"
                     "ee.src.q q3, q0, q1\n ee.src.q q4, q1, q2\n"
                     "ee.ld.128.usar.ip q0, %[i], 16\n ee.vld.128.ip q1, %[i], 16\n ee.vld.128.ip q2, %[i], 0\n"
                     "ee.src.q q5, q0, q1\n ee.src.q q0, q1, q2\n"
                     : [r] "+a"(re), [i] "+a"(im)
                     :
                     : "memory");
}

/* C (re, im) of the template in q6, q7 against the window in q3, q4, q5, q0. */
INLINE void dot_pie(int32_t *cr, int32_t *ci)
{
    int32_t r, i;
    __asm__ volatile("ee.zero.accx\n ee.vmulas.s8.accx q3, q6\n ee.vmulas.s8.accx q4, q7\n rur.accx_0 %[r]\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx q5, q6\n ee.vmulas.s8.accx q0, q7\n rur.accx_0 %[i]\n"
                     : [r] "=&a"(r), [i] "=&a"(i)
                     :
                     :);
    *cr = r;
    *ci = i;
}
#else
#define PIE_ON 0
#endif

/* a stronger than b: l1_a / s_a > l1_b / s_b, then the earlier position. */
INLINE int stronger(uint32_t ga, int32_t la, int32_t sa, uint32_t gb, int32_t lb, int32_t sb)
{
    int32_t x = la * sb, y = lb * sa;
    return x != y ? x > y : sn_gdiff(ga, gb) < 0;
}

typedef struct {
    int32_t l[SN_CANDIDATES_MAX], s[SN_CANDIDATES_MAX];
} cand_list;

/* Adds a window's candidate. When the list is full the weakest goes (or the new one, if it is the weakest), so the
 * list holds the strongest SN_CANDIDATES_MAX in position order (lane: "keep the strongest"). */
LOCAL void push_candidate(sn_slot *out, cand_list *cl, uint32_t g, int32_t l, int32_t s)
{
    if (out->ncand < SN_CANDIDATES_MAX) {
        out->cand[out->ncand] = g;
        cl->l[out->ncand] = l;
        cl->s[out->ncand] = s;
        out->ncand++;
        return;
    }
    out->cand_dropped++;
    unsigned weakest = 0;
    for (unsigned c = 1; c < out->ncand; c++)
        if (stronger(out->cand[weakest], cl->l[weakest], cl->s[weakest], out->cand[c], cl->l[c], cl->s[c]))
            weakest = c;
    if (!stronger(g, l, s, out->cand[weakest], cl->l[weakest], cl->s[weakest]))
        return;
    for (unsigned c = weakest; c + 1 < out->ncand; c++) {
        out->cand[c] = out->cand[c + 1];
        cl->l[c] = cl->l[c + 1];
        cl->s[c] = cl->s[c + 1];
    }
    out->cand[out->ncand - 1] = g;
    cl->l[out->ncand - 1] = l;
    cl->s[out->ncand - 1] = s;
}

#ifdef __XTENSA__
/* u of one parity from the 16-byte aligned index a: re[a .. a + 47] into q0..q2, im into q3..q5. */
INLINE void blocks_pie(const int8_t *re, const int8_t *im)
{
    __asm__ volatile("ee.vld.128.ip q0, %[r], 16\n ee.vld.128.ip q1, %[r], 16\n ee.vld.128.ip q2, %[r], 0\n"
                     "ee.vld.128.ip q3, %[i], 16\n ee.vld.128.ip q4, %[i], 16\n ee.vld.128.ip q5, %[i], 0\n"
                     : [r] "+a"(re), [i] "+a"(im)
                     :
                     : "memory");
}

/* The 48-entry template t (sn_search_t[r]: symbol 0 at offset r) against the re blocks in q0..q2, into ACCX. The
 * template goes through q6, q7: forwards here, backwards in dot_im_pie(), which continues from where this stops. */
INLINE const int8_t *dot_re_pie(const int8_t *t)
{
    __asm__ volatile("ee.zero.accx\n ee.vld.128.ip q6, %[t], 16\n"
                     "ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q0, q6\n"
                     "ee.vmulas.s8.accx.ld.ip q6, %[t], -16, q1, q7\n"
                     "ee.vmulas.s8.accx q2, q6\n"
                     : [t] "+a"(t)
                     :
                     : "memory");
    return t;
}

/* Reads the re result, then the same template against the im blocks in q3..q5. */
INLINE int32_t dot_im_pie(const int8_t *t)
{
    int32_t r;
    __asm__ volatile("rur.accx_0 %[r]\n ee.zero.accx\n"
                     "ee.vmulas.s8.accx.ld.ip q7, %[t], -16, q5, q6\n"
                     "ee.vmulas.s8.accx.ld.ip q6, %[t], 0, q4, q7\n"
                     "ee.vmulas.s8.accx q3, q6\n"
                     : [t] "+a"(t), [r] "=&a"(r)
                     :
                     : "memory");
    return r;
}

INLINE int32_t accx_pie(void)
{
    int32_t r;
    __asm__ volatile("rur.accx_0 %0\n" : "=a"(r));
    return r;
}

typedef struct {
    int32_t l, s;
    uint32_t g;
} best_t;

/* 48 entries of u from x (16-byte aligned) into q0..q2. */
INLINE void block3_pie(const int8_t *x)
{
    __asm__ volatile("ee.vld.128.ip q0, %[x], 16\n ee.vld.128.ip q1, %[x], 16\n ee.vld.128.ip q2, %[x], 0\n"
                     : [x] "+a"(x)
                     :
                     : "memory");
}

/* C of symbol 0 at the 16 positions 2 .. 17 of the u in q0..q2 (sn_search_t[2..17], one after the other) into
 * o[0..15]. Straight-line: each position's template streams through q3..q7 while the one before is multiplied. */
LOCAL void corr16_pie(int32_t *o)
{
    const int8_t *t = sn_search_t[2];
    int32_t r;
    __asm__ volatile("ee.vld.128.ip q3, %[t], 16\n ee.vld.128.ip q4, %[t], 16\n ee.vld.128.ip q5, %[t], 16\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q6, %[t], 16, q0, q3\n ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q1, q4\n"
                     "ee.vmulas.s8.accx.ld.ip q3, %[t], 16, q2, q5\n rur.accx_0 %[r]\n s32i %[r], %[o], 0\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q4, %[t], 16, q0, q6\n ee.vmulas.s8.accx.ld.ip q5, %[t], 16, q1, q7\n"
                     "ee.vmulas.s8.accx.ld.ip q6, %[t], 16, q2, q3\n rur.accx_0 %[r]\n s32i %[r], %[o], 4\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q0, q4\n ee.vmulas.s8.accx.ld.ip q3, %[t], 16, q1, q5\n"
                     "ee.vmulas.s8.accx.ld.ip q4, %[t], 16, q2, q6\n rur.accx_0 %[r]\n s32i %[r], %[o], 8\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q5, %[t], 16, q0, q7\n ee.vmulas.s8.accx.ld.ip q6, %[t], 16, q1, q3\n"
                     "ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q2, q4\n rur.accx_0 %[r]\n s32i %[r], %[o], 12\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q3, %[t], 16, q0, q5\n ee.vmulas.s8.accx.ld.ip q4, %[t], 16, q1, q6\n"
                     "ee.vmulas.s8.accx.ld.ip q5, %[t], 16, q2, q7\n rur.accx_0 %[r]\n s32i %[r], %[o], 16\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q6, %[t], 16, q0, q3\n ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q1, q4\n"
                     "ee.vmulas.s8.accx.ld.ip q3, %[t], 16, q2, q5\n rur.accx_0 %[r]\n s32i %[r], %[o], 20\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q4, %[t], 16, q0, q6\n ee.vmulas.s8.accx.ld.ip q5, %[t], 16, q1, q7\n"
                     "ee.vmulas.s8.accx.ld.ip q6, %[t], 16, q2, q3\n rur.accx_0 %[r]\n s32i %[r], %[o], 24\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q0, q4\n ee.vmulas.s8.accx.ld.ip q3, %[t], 16, q1, q5\n"
                     "ee.vmulas.s8.accx.ld.ip q4, %[t], 16, q2, q6\n rur.accx_0 %[r]\n s32i %[r], %[o], 28\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q5, %[t], 16, q0, q7\n ee.vmulas.s8.accx.ld.ip q6, %[t], 16, q1, q3\n"
                     "ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q2, q4\n rur.accx_0 %[r]\n s32i %[r], %[o], 32\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q3, %[t], 16, q0, q5\n ee.vmulas.s8.accx.ld.ip q4, %[t], 16, q1, q6\n"
                     "ee.vmulas.s8.accx.ld.ip q5, %[t], 16, q2, q7\n rur.accx_0 %[r]\n s32i %[r], %[o], 36\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q6, %[t], 16, q0, q3\n ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q1, q4\n"
                     "ee.vmulas.s8.accx.ld.ip q3, %[t], 16, q2, q5\n rur.accx_0 %[r]\n s32i %[r], %[o], 40\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q4, %[t], 16, q0, q6\n ee.vmulas.s8.accx.ld.ip q5, %[t], 16, q1, q7\n"
                     "ee.vmulas.s8.accx.ld.ip q6, %[t], 16, q2, q3\n rur.accx_0 %[r]\n s32i %[r], %[o], 44\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q0, q4\n ee.vmulas.s8.accx.ld.ip q3, %[t], 16, q1, q5\n"
                     "ee.vmulas.s8.accx.ld.ip q4, %[t], 16, q2, q6\n rur.accx_0 %[r]\n s32i %[r], %[o], 48\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q5, %[t], 16, q0, q7\n ee.vmulas.s8.accx.ld.ip q6, %[t], 16, q1, q3\n"
                     "ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q2, q4\n rur.accx_0 %[r]\n s32i %[r], %[o], 52\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q3, %[t], 16, q0, q5\n ee.vmulas.s8.accx.ld.ip q4, %[t], 16, q1, q6\n"
                     "ee.vmulas.s8.accx.ld.ip q5, %[t], 16, q2, q7\n rur.accx_0 %[r]\n s32i %[r], %[o], 56\n"
                     "ee.zero.accx\n ee.vmulas.s8.accx.ld.ip q6, %[t], 16, q0, q3\n ee.vmulas.s8.accx.ld.ip q7, %[t], 16, q1, q4\n"
                     "ee.vmulas.s8.accx.ld.ip q3, %[t], 16, q2, q5\n rur.accx_0 %[r]\n s32i %[r], %[o], 60\n"
                     : [t] "+a"(t), [r] "=&a"(r)
                     : [o] "a"(o)
                     : "memory");
}

/* gate_c() on the SIMD unit. */
LOCAL int gate_pie(const sn_slot *out, unsigned k)
{
    int32_t a = 0, e = 0;
    for (unsigned p = 0; p < 2; p++) {
        const int8_t *r = out->re[p] + k - 32, *i = out->im[p] + k - 32;
        int32_t ap, ep;
        __asm__ volatile("ee.vld.128.ip q2, %[r], 16\n ee.vld.128.ip q3, %[r], 16\n"
                         "ee.vld.128.ip q0, %[r], 16\n ee.vld.128.ip q1, %[r], 16\n"
                         "ee.vld.128.ip q6, %[i], 16\n ee.vld.128.ip q7, %[i], 16\n"
                         "ee.vld.128.ip q4, %[i], 16\n ee.vld.128.ip q5, %[i], 16\n"
                         "ee.zero.accx\n ee.vmulas.s8.accx q0, q2\n ee.vmulas.s8.accx q1, q3\n"
                         "ee.vmulas.s8.accx q4, q6\n ee.vmulas.s8.accx q5, q7\n"
                         "ee.zero.qacc\n" /* filler while the accumulations settle */
                         "rur.accx_0 %[ap]\n ee.zero.accx\n"
                         "ee.vmulas.s8.accx q0, q0\n ee.vmulas.s8.accx q1, q1\n ee.vmulas.s8.accx q2, q2\n"
                         "ee.vmulas.s8.accx q3, q3\n ee.vmulas.s8.accx q4, q4\n ee.vmulas.s8.accx q5, q5\n"
                         "ee.vmulas.s8.accx q6, q6\n ee.vmulas.s8.accx q7, q7\n rur.accx_0 %[ep]\n"
                         : [r] "+a"(r), [i] "+a"(i), [ap] "=&a"(ap), [ep] "=&a"(ep)
                         :
                         : "memory");
        a += ap;
        e += ep;
    }
    return gate_pass(a, e);
}

/* One parity of a whole window (32 positions from k, k = 2 mod 16) of search(), into best. */
LOCAL void window_parity_pie(const sn_slot *out, unsigned p, unsigned k, uint32_t g1, int32_t thresh, int32_t floor,
                              int32_t *S, unsigned *knext, best_t *best)
{
    const uint8_t *A = out->ab[p];
    int32_t sw[32], cr[32], ci[32];
    int32_t s = *S;
    if (k != *knext) {
        s = 0;
        for (unsigned t = 0; t < SN_NT; t++)
            s += A[k + t];
    }
    int any = 0;
    for (unsigned j = 0; j < 32; j++) {
        sw[j] = s;
        any |= s >= floor;
        s += (int32_t)A[k + j + SN_NT] - (int32_t)A[k + j];
    }
    *S = s;
    *knext = k + 32;
    best->l = -1;
    if (!any)
        return;
    unsigned a = k >> 4;
    for (unsigned h = 0; h < 2; h++) {
        block3_pie(out->re[p] + 16 * (a + h));
        corr16_pie(cr + 16 * h);
        block3_pie(out->im[p] + 16 * (a + h));
        corr16_pie(ci + 16 * h);
    }
    int32_t bl = -1, bs = 0;
    unsigned bj = 0;
    for (unsigned j = 0; j < 32; j++) {
        int32_t l1 = iabs(cr[j]) + iabs(ci[j]), sv = sw[j];
        if (sv >= floor && l1 * 32 >= thresh * sv && l1 > bl) {
            bl = l1;
            bs = sv;
            bj = j;
        }
    }
    best->l = bl;
    best->s = bs;
    best->g = (g1 + 2 * bj) & SN_GMASK;
}

/* One parity's positions g1, g1 + 2, ... up to n of them, of search(): S is a running sum over |re| + |im| (out->ab),
 * u stays in q0..q5 for 16 positions at a time, and the scalar work is placed where the SIMD unit is busy. */
LOCAL void search_parity_pie(const sn_slot *out, unsigned p, unsigned k, unsigned n, uint32_t g1, int32_t thresh,
                              int32_t floor, int32_t *S, unsigned *knext, best_t *best)
{
    const int8_t *R = out->re[p], *I = out->im[p];
    const uint8_t *A = out->ab[p];
    int32_t s = *S;
    if (k != *knext) {
        s = 0;
        for (unsigned t = 0; t < SN_NT; t++)
            s += A[k + t];
    }
    int32_t bl = -1, bs = 0;
    unsigned bj = 0, loaded = ~0u;
    for (unsigned j = 0; j < n; j++, k++) {
        int32_t sv = s;
        s += (int32_t)A[k + SN_NT] - (int32_t)A[k]; /* S of k + 1 */
        if (sv < floor)
            continue;
        if (k >> 4 != loaded) {
            loaded = k >> 4;
            blocks_pie(R + 16 * loaded, I + 16 * loaded);
        }
        const int8_t *t = dot_re_pie(sn_search_t[k & 15]);
        int32_t lim = thresh * sv;
        int32_t cr = dot_im_pie(t);
        cr = iabs(cr);
        int32_t l1 = cr + iabs(accx_pie());
        if (l1 * 32 >= lim && l1 > bl) {
            bl = l1;
            bs = sv;
            bj = j;
        }
    }
    *S = s;
    *knext = k;
    best->l = bl;
    best->s = bs;
    best->g = (g1 + 2 * bj) & SN_GMASK;
}

/*
 * search() on the SIMD unit, window by window and within a window parity by parity. Each parity keeps the first of
 * its strongest positions; of the two, the stronger wins, the earlier on a tie: the same pick as search()'s scan in
 * position order.
 */
LOCAL void search_pie(const sn_config *cfg, sn_slot *out, uint32_t gs, uint32_t ge, uint32_t deadline)
{
    cand_list cl;
    const int32_t thresh = (int32_t)cfg->thresh, floor = (int32_t)cfg->floor;
    const uint32_t gbase = out->gbase;
    int32_t S[2] = {0, 0};
    unsigned knext[2] = {~0u, ~0u};
    uint32_t g = gs;
    for (;;) {
        uint32_t wend = g | (SN_SYMBOL - 1);
        if (sn_gdiff(wend, ge) > 0)
            wend = ge;
        if ((int32_t)(ccount() - deadline) > 0) { /* out of time: leave the rest of the unit unsearched */
            out->windows_cut = (unsigned)(sn_gdiff(ge, g) / SN_SYMBOL) + 1;
            break;
        }
        best_t b[2] = {{-1, 0, 0}, {-1, 0, 0}};
        uint32_t wb = g & ~(uint32_t)(SN_SYMBOL - 1);
        int open = sn_gdiff((wb - SN_SYMBOL) & SN_GMASK, out->g_valid) < 0 ||
                   gate_pie(out, ((wb - gbase) & SN_GMASK) >> 1);
        for (unsigned p = 0; open && p < 2; p++) {
            uint32_t g1 = (g + ((p - g) & 1)) & SN_GMASK;
            if (sn_gdiff(g1, wend) > 0)
                continue;
            unsigned k = (((g1 - gbase) & SN_GMASK) >> 1) + 2;
            unsigned n = ((unsigned)sn_gdiff(wend, g1) >> 1) + 1;
            if (n == 32 && (k & 15) == 2) /* a whole window (always, but at the ends of the range) */
                window_parity_pie(out, g1 & 1, k, g1, thresh, floor, &S[g1 & 1], &knext[g1 & 1], &b[p]);
            else
                search_parity_pie(out, g1 & 1, k, n, g1, thresh, floor, &S[g1 & 1], &knext[g1 & 1], &b[p]);
        }
        unsigned w = b[1].l > b[0].l || (b[1].l == b[0].l && sn_gdiff(b[1].g, b[0].g) < 0);
        if (b[w].l >= 0)
            push_candidate(out, &cl, b[w].g, b[w].l, b[w].s);
        if (wend == ge)
            break;
        g = (wend + 1) & SN_GMASK;
    }
}
#endif

/* Preamble search over positions gs .. ge (lane, "preamble search"). */
COLD void search_c(const sn_config *cfg, sn_slot *out, uint32_t gs, uint32_t ge)
{
    cand_list cl;
    uint32_t window = 0, best_g = 0;
    int32_t best_l = -1, best_s = 0;
    int first = 1;
    const int8_t *t0 = sn_templates32[0];
    int open = 0;
    for (uint32_t g = gs; sn_gdiff(g, ge) <= 0; g = (g + 1) & SN_GMASK) {
        if (first || g / SN_SYMBOL != window) {
            if (best_l >= 0)
                push_candidate(out, &cl, best_g, best_l, best_s);
            window = g / SN_SYMBOL;
            best_l = -1;
            first = 0;
            uint32_t wb = window * SN_SYMBOL;
            open = sn_gdiff((wb - SN_SYMBOL) & SN_GMASK, out->g_valid) < 0 ||
                   gate_c(out, ((wb - out->gbase) & SN_GMASK) >> 1);
        }
        if (!open)
            continue;
        unsigned p = g & 1, k = (((g - out->gbase) & SN_GMASK) >> 1) + 2;
        int32_t cr, ci, s;
            corr_c(t0, out->re[p] + k, out->im[p] + k, &cr, &ci, &s);
        int32_t l1 = iabs(cr) + iabs(ci);
        if (l1 * 32 >= (int32_t)cfg->thresh * s && s >= (int32_t)cfg->floor && l1 > best_l) {
            best_l = l1;
            best_s = s;
            best_g = g;
        }
    }
    if (best_l >= 0)
        push_candidate(out, &cl, best_g, best_l, best_s);
}

INLINE void search(const sn_config *cfg, sn_slot *out, uint32_t gs, uint32_t ge, uint32_t deadline)
{
    (void)deadline;
#ifdef __XTENSA__
    if (PIE_ON) {
        search_pie(cfg, out, gs, ge, deadline);
        return;
    }
#endif
    search_c(cfg, out, gs, ge);
}


/* The filter for a chunk's nout outputs into z; returns the sum of |z|^2 of those from kown on, and in *all that of
 * all of them. */
COLD uint32_t fir_chunk_c(zchunk *z, unsigned nout, unsigned kown, uint32_t *all)
{
    uint32_t pw = 0, pa = 0;
    for (unsigned k = 0; k < nout; k++) {
        int32_t zr, zi;
        fir_c(4 * k, &zr, &zi);
        z->r[k & 1][8 + k / 2] = (int16_t)zr;
        z->i[k & 1][8 + k / 2] = (int16_t)zi;
        pa += (uint32_t)(zr * zr + zi * zi);
        if (k >= kown)
            pw += (uint32_t)(zr * zr + zi * zi);
    }
    *all = pa;
    return pw;
}

/* u (differential, saturate) of the first n of one parity's 8 outputs, into R, I, A. Bit j of the result: output j had
 * to be saturated. */
LOCAL unsigned u8_c(const int16_t *zr, const int16_t *zi, unsigned n, unsigned shift, int8_t *R, int8_t *I,
                     uint8_t *A)
{
    unsigned sat = 0;
    const int32_t half = shift ? 1 << (shift - 1) : 0; /* round to nearest, see sniff154.py (_asr) */
    for (unsigned j = 0; j < n; j++) {
        int32_t a = zr[8 + j], b = zi[8 + j], c = zr[7 + j], d = zi[7 + j];
        int32_t re = (a * c + b * d + half) >> shift, im = (b * c - a * d + half) >> shift;
        if ((uint32_t)(re + U_MAX) > 2u * U_MAX || (uint32_t)(im + U_MAX) > 2u * U_MAX)
            sat |= (unsigned)saturate(&re, &im) << j;
        R[j] = (int8_t)re;
        I[j] = (int8_t)im;
        A[j] = (uint8_t)(iabs(re) + iabs(im));
    }
    return sat;
}

#ifdef __XTENSA__
static const int16_t u_max16 = U_MAX;
/* saturate() in four steps of 8, 4, 2 and 1 halvings: a step is taken where some component y of the lane still has
 * |y >> (step - 1)| > 127, i.e. y > 128 * 2^(step - 1) - 1 or y < -127 * 2^(step - 1). First the 1 that ee.vmul.s16
 * multiplies by to shift (it shifts its products right by SAR). */
static const int16_t sat_steps[9] = {1, 16383, -16256, 1023, -1016, 255, -254, 127, -127};

/* u8_c() for all 8 outputs on the SIMD unit: the products in QACC (40-bit lanes), shifted back to int16 lanes, and
 * returns the same bits of saturated outputs. R, I, A are 8-byte aligned. Needs shift >= 11, so that no lane of the shifted products can exceed int16 (|z| < 5200). half holds two
 * factors whose product is the rounding term 2^(shift - 1), each within int16. */
LOCAL int u8_pie(const int16_t *zr, const int16_t *zi, unsigned shift, const int16_t *half, int8_t *R, int8_t *I,
                 uint8_t *A)
{
    const int16_t *pr = zr + 7, *pi = zi + 7;
    uint32_t m0, m1, m2, m3;
    __asm__ volatile(
        "ee.vld.128.ip q0, %[zr], 0\n ee.vld.128.ip q1, %[zi], 0\n"
        "ee.ld.128.usar.ip q2, %[pr], 16\n ee.vld.128.ip q3, %[pr], 0\n ee.src.q q4, q2, q3\n"
        "ee.ld.128.usar.ip q2, %[pi], 16\n ee.vld.128.ip q3, %[pi], 0\n ee.src.q q5, q2, q3\n"
        "ee.vldbc.16.ip q2, %[h], 2\n ee.vldbc.16 q3, %[h]\n ee.zero.q q7\n ee.vsubs.s16 q7, q7, q0\n"
        /* re = (zr * pr + zi * pi + half) >> shift into q6, im = (zi * pr - zr * pi + half) >> shift into q7 */
        "ee.zero.qacc\n ee.vmulas.s16.qacc q0, q4\n ee.vmulas.s16.qacc q1, q5\n ee.vmulas.s16.qacc q2, q3\n"
        "ee.srcmb.s16.qacc q6, %[sh], 0\n"
        "ee.zero.qacc\n ee.vmulas.s16.qacc q1, q4\n ee.vmulas.s16.qacc q7, q5\n ee.vmulas.s16.qacc q2, q3\n"
        "ee.srcmb.s16.qacc q7, %[sh], 0\n ee.zero.q q2\n"
        /* lanes outside -127 .. 127 */
        "ee.vldbc.16 q0, %[c]\n ee.vsubs.s16 q1, q2, q0\n"
        "ee.vcmp.gt.s16 q3, q6, q0\n ee.vcmp.lt.s16 q4, q6, q1\n ee.orq q3, q3, q4\n"
        "ee.vcmp.gt.s16 q4, q7, q0\n ee.orq q3, q3, q4\n ee.vcmp.lt.s16 q4, q7, q1\n ee.orq q3, q3, q4\n"
        "ee.movi.32.a q3, %[m0], 0\n ee.movi.32.a q3, %[m1], 1\n ee.movi.32.a q3, %[m2], 2\n ee.movi.32.a q3, %[m3], 3\n"
        : [pr] "+a"(pr), [pi] "+a"(pi), [h] "+a"(half), [m0] "=a"(m0), [m1] "=a"(m1), [m2] "=a"(m2), [m3] "=a"(m3)
        : [zr] "a"(zr + 8), [zi] "a"(zi + 8), [sh] "a"(shift), [c] "a"(&u_max16)
        : "memory");
    unsigned sat = 0;
    if (m0 | m1 | m2 | m3) {
        sat = (m0 & 1) | (m0 >> 15 & 2) | (m1 & 1) << 2 | (m1 >> 13 & 8) | (m2 & 1) << 4 | (m2 >> 11 & 32) |
              (m3 & 1) << 6 | (m3 >> 9 & 128);
        const int16_t *t = sat_steps;
        const int32_t s8 = 8, s4 = 4, s2 = 2, s1 = 1;
#define SAT_STEP(SH) "ee.vldbc.16.ip q0, %[t], 2\n ee.vldbc.16.ip q1, %[t], 2\n" \
    "ee.vcmp.gt.s16 q2, q6, q0\n ee.vcmp.lt.s16 q3, q6, q1\n ee.orq q2, q2, q3\n" \
    "ee.vcmp.gt.s16 q3, q7, q0\n ee.orq q2, q2, q3\n ee.vcmp.lt.s16 q3, q7, q1\n ee.orq q2, q2, q3\n" \
    "wsr.sar %[" SH "]\n ee.vmul.s16 q3, q6, q5\n ee.vmul.s16 q4, q7, q5\n" \
    "ee.xorq q3, q3, q6\n ee.andq q3, q3, q2\n ee.xorq q6, q6, q3\n" \
    "ee.xorq q4, q4, q7\n ee.andq q4, q4, q2\n ee.xorq q7, q7, q4\n"
        /* 8 halvings are needed only where |u| can exceed 16383: (2 * 5200^2) >> shift reaches 2^14 for shift <= 11 */
        if (shift <= 11)
            __asm__ volatile("ee.vldbc.16.ip q5, %[t], 2\n" SAT_STEP("s8") "ee.zero.q q2\n"
                             : [t] "+a"(t)
                             : [s8] "a"(s8)
                             : "memory");
        else
            __asm__ volatile("ee.vldbc.16.ip q5, %[t], 6\n" : [t] "+a"(t) : : "memory");
        __asm__ volatile(SAT_STEP("s4") SAT_STEP("s2") SAT_STEP("s1") "ee.zero.q q2\n"
                         : [t] "+a"(t)
                         : [s4] "a"(s4), [s2] "a"(s2), [s1] "a"(s1)
                         : "memory");
#undef SAT_STEP
    }
    uint32_t r0, r1, i0, i1, a0, a1;
    __asm__ volatile(
        /* |re| + |im|: (x ^ m) - m with m = (x < 0), q2 is still zero */
        "ee.vcmp.lt.s16 q3, q6, q2\n ee.xorq q4, q6, q3\n ee.vsubs.s16 q4, q4, q3\n"
        "ee.vcmp.lt.s16 q3, q7, q2\n ee.xorq q5, q7, q3\n ee.vsubs.s16 q5, q5, q3\n ee.vadds.s16 q4, q4, q5\n"
        /* the low bytes: re then im in q6, |re| + |im| in q4 */
        "ee.vunzip.8 q6, q7\n ee.vunzip.8 q4, q5\n"
        "ee.movi.32.a q6, %[r0], 0\n ee.movi.32.a q6, %[r1], 1\n ee.movi.32.a q6, %[i0], 2\n"
        "ee.movi.32.a q6, %[i1], 3\n ee.movi.32.a q4, %[a0], 0\n ee.movi.32.a q4, %[a1], 1\n"
        : [r0] "=a"(r0), [r1] "=a"(r1), [i0] "=a"(i0), [i1] "=a"(i1), [a0] "=a"(a0), [a1] "=a"(a1)
        :
        :);
    uint32_t *wr = (uint32_t *)(void *)R, *wi = (uint32_t *)(void *)I, *wa = (uint32_t *)(void *)A;
    wr[0] = r0;
    wr[1] = r1;
    wi[0] = i0;
    wi[1] = i1;
    wa[0] = a0;
    wa[1] = a1;
    return sat;
}
#endif

void SN_ATTR SN(sn_lane)(const sn_config *cfg, const uint32_t *cur, const uint32_t *prev, unsigned first,
                         unsigned count, uint32_t pair_start, unsigned slip, int have_prev, sn_slot *out,
                         void (*idle)(void))
{
    const unsigned ring0 = first + slip; /* ring index of pair_start */
    const unsigned n = count - slip;
    const uint32_t g_first = pair_start >> 2; /* smallest g with 4g + 3 >= pair_start */
    const uint32_t g_last = (pair_start + n - 4) >> 2;
    /* First filter output: SN_PRE + 2 before the unit, or (first unit) the first whose window lies in the unit. */
    const uint32_t gz = have_prev ? (g_first - SN_PRE - 2) & SN_GMASK
                                  : ((pair_start >> 2) + (((pair_start & 3) + 19) >> 2)) & SN_GMASK;
    const uint32_t gu = (gz + 2) & SN_GMASK;
    const uint32_t g_own = have_prev ? g_first : gu;
    /*
     * u is stored from gbase: gz rounded down to a block (with history), or to a multiple of 32 (first unit; the
     * outputs before gz are never read, see g_valid). A chunk of 16 outputs then stores 8 u per parity at an 8-byte
     * aligned index and never straddles a block. With history the lane filters one more block before gbase, whose
     * power sets the shift of gbase's block (block_shifts in the model); g_full is the first output with a valid z.
     */
    const uint32_t gbase = have_prev ? gz & ~(SN_BLOCK - 1u) : gz & ~31u;
    const uint32_t ga = have_prev ? (gbase - SN_BLOCK) & SN_GMASK : gbase;
    const uint32_t g_full = have_prev ? ga : gz;
    const unsigned off = (unsigned)sn_gdiff(gbase, ga); /* outputs filtered only for their power */
    const unsigned nz = (unsigned)sn_gdiff(g_last, ga) + 1;

    out->gbase = gbase;
    out->g_valid = gu;
    out->g_first = g_own;
    out->n = (unsigned)sn_gdiff(g_last, g_own) + 1;
    out->saturated = 0;
    out->block_first = g_own / SN_BLOCK;
    out->nblocks = (unsigned)(((g_last / SN_BLOCK) - out->block_first) & (SN_GMASK / SN_BLOCK)) + 1;
    uint32_t *power = out->power;
    for (unsigned b = 0; b < out->nblocks; b++)
        power[b] = 0;
    out->ncand = out->cand_dropped = out->windows_cut = 0;
#ifdef __XTENSA__
    const uint32_t deadline = ccount() + SN_SEARCH_DEADLINE;
#else
    const uint32_t deadline = 0;
#endif

    /* filter, u, block power: chunks of 16 outputs; y index 16 is pair c0 = 4 * (first output of the chunk) */
    uint32_t c0 = 4u * ga;
    {
        const uint32_t *w = pairs_at(cur, prev, ring0, pair_start, c0 - 16, 16);
#ifdef __XTENSA__
        if (PIE_ON)
            unpack_pie(w, 16, 0);
        else
#endif
            unpack_c(w, 16, 0);
    }
    const unsigned base = cfg->u_shift;
    unsigned shift = base;
    uint32_t cblk = ~0u; /* block of the previous chunk, and the sum of |z|^2 over that block so far */
    uint64_t facc = 0;
    int cfull = 0;       /* that block is complete: it starts at or after g_full */
    const uint32_t block_first = out->block_first;
    const unsigned k_own = (unsigned)sn_gdiff(g_own, ga); /* first output index the unit owns */
    unsigned nsat = 0;
    uint32_t sat_blocks[2] = {0, 0};
    unsigned tick = 0;
    /* block power, (sum of |z|^2) >> 8: |z| < 5200 (10-bit input, sum of |taps| 41346 >> 12), so the sum of a chunk
     * fits 31 bits and that of a block 64 */
    uint64_t pacc = 0;
    unsigned pb = 0;
    zchunk z;
    for (unsigned p = 0; p < 2; p++)
        z.r[p][7] = z.i[p][7] = 0;
#ifdef __XTENSA__
    const int pie = PIE_ON;
    int upie = 0;
    int16_t half2[2]; /* 2^(shift - 1) as a product of two int16 (u8_pie) */
#endif
    for (unsigned done = 0; done < nz; done += 16, c0 += CHUNK) {
        unsigned nout = nz - done < 16 ? nz - done : 16;
        uint32_t t0 = cc();
        const uint32_t *w = pairs_at(cur, prev, ring0, pair_start, c0, 4 * nout);
#ifdef __XTENSA__
        if (pie)
            unpack_pie(w, 4 * nout, 16);
        else
#endif
            unpack_c(w, 4 * nout, 16);
        uint32_t t1 = cc();
        PT(0, t1 - t0);
        /* the outputs from kown on are the unit's own; the whole chunk lies in block b */
        unsigned kown = k_own > done ? k_own - done : 0;
        const uint32_t blk = ((ga + done) & SN_GMASK) / SN_BLOCK;
        unsigned b = (unsigned)((blk - block_first) & (SN_GMASK / SN_BLOCK));
        if (blk != cblk) { /* a new block: its shift from the power of the one before */
            shift = base;
            if (!cfg->fixed && cblk != ~0u && cfull) {
                int ns = (int)bit_length((uint32_t)(facc >> 8)) - SN_AGC_HEADROOM;
                shift = ns > (int)SN_SHIFT_MAX ? SN_SHIFT_MAX : ns > (int)base ? (unsigned)ns : base;
            }
            cblk = blk;
            facc = 0;
            cfull = sn_gdiff((blk * SN_BLOCK) & SN_GMASK, g_full) >= 0;
#ifdef __XTENSA__
            upie = pie && shift >= 11;
            half2[0] = (int16_t)(shift >= 16 ? 1 << 14 : shift >= 11 ? 1 << (shift - 1) : 0);
            half2[1] = (int16_t)(shift >= 16 ? 1 << (shift - 15) : 1);
#endif
        }
        uint32_t pw = 0, pall = 0;
#ifdef __XTENSA__
        if (pie && nout == 16 && (kown == 0 || kown >= nout)) {
            /* windows at even outputs are 16-byte aligned, odd ones start 4 taps early (sn_fir offset 4) */
            for (unsigned p = 0; p < 2; p++) {
                fir8_pie(sn_fir[0][p], y1, &z.r[p][8]);
                fir8_pie(sn_fir[1][p], y2, &z.i[p][8]);
            }
            pall = power16_pie(&z);
            if (kown == 0)
                pw = pall;
        } else if (pie) { /* the last chunk, and the one where the unit's own outputs begin */
            fir_rows_pie(0);
            for (unsigned k = 0; k < nout; k += 2) {
                int32_t zr, zi;
                fir_pie(y1 + 4 * k, y2 + 4 * k, &zr, &zi);
                z.r[0][8 + k / 2] = (int16_t)zr;
                z.i[0][8 + k / 2] = (int16_t)zi;
                pall += (uint32_t)(zr * zr + zi * zi);
                if (k >= kown)
                    pw += (uint32_t)(zr * zr + zi * zi);
            }
            fir_rows_pie(1);
            for (unsigned k = 1; k < nout; k += 2) {
                int32_t zr, zi;
                fir_pie(y1 + 4 * k - 4, y2 + 4 * k - 4, &zr, &zi);
                z.r[1][8 + k / 2] = (int16_t)zr;
                z.i[1][8 + k / 2] = (int16_t)zi;
                pall += (uint32_t)(zr * zr + zi * zi);
                if (k >= kown)
                    pw += (uint32_t)(zr * zr + zi * zi);
            }
        } else
#endif
            pw = fir_chunk_c(&z, nout, kown, &pall);
        facc += pall;
        if (kown < nout) { /* chunks never straddle a block, and come in block order */
            if (b != pb) {
                power[pb] = (uint32_t)(pacc >> 8);
                pacc = 0;
                pb = b;
            }
            pacc += pw;
        }
        PT(3, cc() - t1);
        for (unsigned p = 0; done < off && p < 2; p++) { /* the block before gbase: z only */
            z.r[p][7] = z.r[p][15];
            z.i[p][7] = z.i[p][15];
        }
        for (unsigned p = 0; done >= off && p < 2; p++) {
            unsigned idx = (done - off) / 2, np = (nout + 1 - p) / 2;
            int8_t *R = out->re[p] + idx, *I = out->im[p] + idx;
            uint8_t *A = out->ab[p] + idx;
            unsigned sat;
#ifdef __XTENSA__
            if (upie)
                sat = (unsigned)u8_pie(z.r[p], z.i[p], shift, half2, R, I, A);
            else
#endif
                sat = u8_c(z.r[p], z.i[p], np, shift, R, I, A);
            for (unsigned j = 0; sat && j < np; j++) /* rare */
                if (sat >> j & 1 && 2 * j + p >= kown) {
                    nsat++;
                    sat_blocks[b >> 5] |= 1u << (b & 31);
                }
            z.r[p][7] = z.r[p][15];
            z.i[p][7] = z.i[p][15];
        }
        PT(1, cc() - t1);
        for (unsigned k = 0; k < 16; k++) {
            y1[k] = y1[k + CHUNK];
            y2[k] = y2[k + CHUNK];
        }
        if (idle && ++tick == IDLE_CHUNKS) {
            tick = 0;
            idle();
        }
    }
    power[pb] = (uint32_t)(pacc >> 8);
    out->saturated = nsat;
    out->sat_blocks[0] = sat_blocks[0];
    out->sat_blocks[1] = sat_blocks[1];

    /* symbol starts whose last sample (g0 + 64) belongs to the unit; the model searches from the unit's first u when
     * there is no history */
    uint32_t gs = have_prev ? (g_first - SN_SYMBOL) & SN_GMASK : g_own;
    uint32_t ge = (g_last - SN_SYMBOL) & SN_GMASK;
    uint32_t t2 = cc();
    if (sn_gdiff(ge, gs) >= 0)
        search(cfg, out, gs, ge, deadline);
    PT(2, cc() - t2);
#if defined(PROFILE) && defined(__XTENSA__)
    uint32_t t_all = cc() - (deadline - SN_SEARCH_DEADLINE);
    if (t_all > sn_prof_max[0]) {
        sn_prof_max[0] = t_all;
        sn_prof_max[1] = t2 - (deadline - SN_SEARCH_DEADLINE);
        sn_prof_max[2] = out->saturated;
        sn_prof_max[3] = out->windows_cut;
    }
#endif
}

/* ---- decoder ------------------------------------------------------------------------------------------------ */

#ifndef SN_CORE1
void sn_decoder_init(sn_decoder *d, const sn_config *cfg)
{
    uint8_t *p = (uint8_t *)d;
    for (unsigned i = 0; i < sizeof(*d); i++)
        p[i] = 0;
    d->cfg.u_shift = cfg->u_shift;
    d->cfg.thresh = cfg->thresh;
    d->cfg.floor = cfg->floor;
    d->state = SN_SEARCH;
}
#endif

INLINE int have(const sn_decoder *d, uint32_t g_last) { return sn_gdiff(g_last, d->end) < 0; }

/* C and S of symbol s at position g, from the slot (_corr). -1 if the model would not have the samples, or the
 * slot does not hold them (a bug either way). */
INLINE int corr(const sn_decoder *d, unsigned s, uint32_t g, int32_t *cr, int32_t *ci, int32_t *sum)
{
    const sn_slot *sl = d->slot;
    if (sn_gdiff(g, d->base) < 0 || sn_gdiff((g + 4) & SN_GMASK, sl->g_valid) < 0)
        return -1;
    unsigned off = (g - sl->gbase) & SN_GMASK, k = (off >> 1) + 2;
    if (k + 32 > SN_SLOT_HALF)
        return -1;
    corr_c(sn_templates32[s], sl->re[off & 1] + k, sl->im[off & 1] + k, cr, ci, sum);
    return 0;
}

/* C of the given templates at g (corr without S): the 8 symbols for symbol(), or one for its timing checks. */
LOCAL int corr_n(const sn_decoder *d, unsigned s0, unsigned ns, uint32_t g, int32_t *cr, int32_t *ci)
{
#ifdef __XTENSA__
    if (PIE_ON) {
        const sn_slot *sl = d->slot;
        if (sn_gdiff(g, d->base) < 0 || sn_gdiff((g + 4) & SN_GMASK, sl->g_valid) < 0)
            return -1;
        unsigned off = (g - sl->gbase) & SN_GMASK, k = (off >> 1) + 2;
        if (k + 32 > SN_SLOT_HALF)
            return -1;
        window_pie(sl->re[off & 1] + k, sl->im[off & 1] + k);
        for (unsigned s = 0; s < ns; s++) {
            template_pie(sn_templates32[s0 + s]);
            dot_pie(&cr[s], &ci[s]);
        }
        return 0;
    }
#endif
    for (unsigned s = 0; s < ns; s++) {
        int32_t sum;
        if (corr(d, s0 + s, g, &cr[s], &ci[s], &sum))
            return -1;
    }
    return 0;
}


INLINE int sat_at(const sn_decoder *d, uint32_t g) { return d->sat_blocks[(g / SN_BLOCK) & 63]; }

INLINE void reset_frame(sn_decoder *d)
{
    d->p_re = d->p_im = 0;
    d->zeros = d->nnib = d->length = 0;
    d->margin_sum = d->best_sum = 0;
    d->nsym = d->early = d->late = d->moves = 0;
    d->sat = 0;
}

/* Decides the symbol at g0 with timing tracking (_symbol). Returns the symbol, -1 if the data is not there yet, -2
 * on an inconsistency. */
LOCAL int symbol(sn_decoder *d)
{
    if (!have(d, (d->g0 + SN_SYMBOL + 1) & SN_GMASK))
        return -1;
    int32_t m[8], c_re[8], c_im[8];
    if (corr_n(d, 0, 8, d->g0, c_re, c_im))
        return -2;
    for (unsigned s = 0; s < 8; s++)
        m[s] = c_re[s] * d->p_re + c_im[s] * d->p_im;
    unsigned s = 0;
    uint32_t best = 0, second = 0;
    for (unsigned k = 0; k < 8; k++) {
        uint32_t a = (uint32_t)iabs(m[k]);
        if (k == 0 || a > best) {
            if (k)
                second = best;
            best = a;
            s = k;
        } else if (a > second) {
            second = a;
        }
    }
    int sym = m[s] < 0 ? (int)s + 8 : (int)s;
    int32_t sign = m[s] < 0 ? -1 : 1;
    int32_t cr = sign * c_re[s], ci = sign * c_im[s];
    int32_t er, ei, lr, li;
    if (corr_n(d, s, 1, (d->g0 - 1) & SN_GMASK, &er, &ei) || corr_n(d, s, 1, (d->g0 + 1) & SN_GMASK, &lr, &li))
        return -2;
    int32_t e = sign * (er * d->p_re + ei * d->p_im), l = sign * (lr * d->p_re + li * d->p_im);
    int32_t on = (int32_t)best, bar = on + (on >> TIMING_MARGIN);
    d->early = e > bar ? d->early + 1 : 0;
    d->late = l > bar ? d->late + 1 : 0;
    d->p_re = d->p_re - (d->p_re >> P_DECAY) + cr;
    d->p_im = d->p_im - (d->p_im >> P_DECAY) + ci;
    unsigned bl = bit_length(best), k = bl > 8 ? bl - 8 : 0;
    d->margin_sum += (best - second) >> k;
    d->best_sum += best >> k;
    d->nsym++;
    if (sat_at(d, d->g0) || sat_at(d, (d->g0 + SN_SYMBOL) & SN_GMASK))
        d->sat = 1;
    int step = 0;
    if (d->early >= TIMING_RUN) {
        step = -1;
        d->early = d->late = 0;
    } else if (d->late >= TIMING_RUN) {
        step = 1;
        d->early = d->late = 0;
    }
    d->moves += step ? 1u : 0u;
    d->g0 = (d->g0 + (uint32_t)(SN_SYMBOL + step)) & SN_GMASK;
    return sym;
}

INLINE void fail(sn_decoder *d)
{
    d->state = SN_SEARCH;
    d->resume = (d->g0 - SN_SYMBOL / 2) & SN_GMASK;
    d->resume_valid = 1;
}

INLINE unsigned crc16(const uint8_t *p, unsigned n)
{
    unsigned crc = 0;
    for (unsigned i = 0; i < n; i++) {
        crc ^= p[i];
        for (unsigned b = 0; b < 8; b++)
            crc = crc & 1 ? (crc >> 1) ^ 0x8408u : crc >> 1;
    }
    return crc;
}

LOCAL void frame_done(sn_decoder *d)
{
    unsigned n = d->length;
    sn_frame *f;
    if (d->nframes < SN_FRAMES_PER_FEED) {
        f = &d->frames[d->nframes++];
    } else {
        d->stats.frames_lost++;
        f = &d->frames[SN_FRAMES_PER_FEED - 1]; /* overwritten; counted */
    }
    for (unsigned k = 0; k < n; k++)
        f->psdu[k] = (uint8_t)(d->nib[2 * k] | d->nib[2 * k + 1] << 4);
    int ok = crc16(f->psdu, n - 2) == (unsigned)(f->psdu[n - 2] | f->psdu[n - 1] << 8);
    d->stats.frames++;
    d->stats.fcs_fail += ok ? 0u : 1u;
    f->length = n;
    f->fcs_ok = ok;
    f->g_sfd_end = d->g_sfd;
    f->p_re = d->p_re;
    f->p_im = d->p_im;
    f->margin_sum = d->margin_sum;
    f->best_sum = d->best_sum;
    f->symbols = d->nsym;
    f->timing_moves = d->moves;
    f->saturated = d->sat;
    f->power = d->sfd_power;
}

LOCAL void step(sn_decoder *d, int sym)
{
    switch (d->state) {
    case SN_SFD:
        if (sym == 0) {
            if (++d->zeros > MAX_ZEROS)
                fail(d);
        } else if (sym == 7) {
            d->state = SN_SFD2;
        } else {
            fail(d);
        }
        break;
    case SN_SFD2:
        if (sym == 0xA) {
            d->stats.sfd++;
            d->g_sfd = d->g0;
            {
                const sn_slot *sl = d->slot;
                unsigned b = (unsigned)((d->g0 / SN_BLOCK - sl->block_first) & (SN_GMASK / SN_BLOCK));
                d->sfd_power = b < sl->nblocks ? sl->power[b] : 0;
            }
            d->state = SN_PHR;
            d->nnib = 0;
        } else {
            fail(d);
        }
        break;
    case SN_PHR:
        d->nib[d->nnib++] = (uint8_t)sym;
        if (d->nnib == 2) {
            d->length = (unsigned)(d->nib[0] | d->nib[1] << 4) & 0x7F;
            d->nnib = 0;
            if (d->length < 5) {
                d->stats.bad_length++;
                fail(d);
            } else {
                d->state = SN_PSDU;
            }
        }
        break;
    case SN_PSDU:
        d->nib[d->nnib++] = (uint8_t)sym;
        if (d->nnib == 2 * d->length) {
            frame_done(d);
            d->state = SN_SEARCH;
            d->resume = (d->g0 - SN_SYMBOL / 2) & SN_GMASK;
            d->resume_valid = 1;
        }
        break;
    default:
        break;
    }
}

/* Tries the next candidate (_search): 1 if it consumed one, 0 if it has to wait, -2 on an inconsistency. */
LOCAL int try_candidate(sn_decoder *d)
{
    while (d->pend_count) {
        uint32_t g = d->pending[d->pend_head];
        int before = sn_gdiff(g, d->base) < 0 || (d->resume_valid && sn_gdiff(g, d->resume) < 0);
        if (!before)
            break;
        d->pend_head = (d->pend_head + 1) & (SN_PENDING_MAX - 1);
        d->pend_count--;
    }
    if (!d->pend_count)
        return 0;
    uint32_t g = d->pending[d->pend_head];
    if (!have(d, (g + SN_SYMBOL * (CONFIRM - 1) + SN_SYMBOL) & SN_GMASK))
        return 0;
    d->pend_head = (d->pend_head + 1) & (SN_PENDING_MAX - 1);
    d->pend_count--;
    reset_frame(d);
    int32_t pr = 0, pi = 0;
    for (unsigned n = 0; n < CONFIRM; n++) {
        int32_t cr, ci, s;
        if (corr(d, 0, (g + SN_SYMBOL * n) & SN_GMASK, &cr, &ci, &s))
            return -2;
        int32_t l1 = iabs(cr) + iabs(ci);
        if (!(l1 * 32 >= (int32_t)d->cfg.thresh * s && s >= (int32_t)d->cfg.floor))
            return 1;
        pr = pr - (pr >> P_DECAY) + cr;
        pi = pi - (pi >> P_DECAY) + ci;
    }
    d->stats.confirmed++;
    d->p_re = pr;
    d->p_im = pi;
    d->zeros = CONFIRM;
    d->g0 = (g + SN_SYMBOL * CONFIRM) & SN_GMASK;
    d->state = SN_SFD;
    return 1;
}

int SN_ATTR SN(sn_decoder_feed)(sn_decoder *d, const sn_slot *r)
{
    d->nframes = 0;
    if (d->have_data && r->g_first != d->end)
        return -1;
    if (!d->have_data) {
        d->base = d->end = r->g_first;
        d->have_data = 1;
    }
    d->slot = r;
    d->end = (r->g_first + r->n) & SN_GMASK;
    /* saturation map: the unit's blocks; the first may be shared with the previous unit */
    for (unsigned b = 0; b < r->nblocks; b++) {
        unsigned idx = (r->block_first + b) & 63;
        uint8_t flag = (uint8_t)((r->sat_blocks[b >> 5] >> (b & 31)) & 1);
        d->sat_blocks[idx] = b == 0 ? (uint8_t)(d->sat_blocks[idx] | flag) : flag;
    }
    for (unsigned c = 0; c < r->ncand; c++) {
        if (d->pend_count == SN_PENDING_MAX)
            return -1;
        d->pending[(d->pend_head + d->pend_count) & (SN_PENDING_MAX - 1)] = r->cand[c];
        d->pend_count++;
    }
    d->stats.candidates += r->ncand;

    for (;;) { /* _run */
        if (d->state == SN_SEARCH) {
            int rc = try_candidate(d);
            if (rc < 0)
                return -1;
            if (!rc)
                break;
        } else {
            int sym = symbol(d);
            if (sym == -2)
                return -1;
            if (sym < 0)
                break;
            step(d, sym);
        }
    }

    /* _trim: what the model keeps: SN_TAIL samples before this unit, and what an unfinished symbol needs */
    uint32_t keep = (r->g_first - SN_TAIL) & SN_GMASK;
    if (sn_gdiff(keep, d->base) < 0)
        keep = d->base;
    if (d->state != SN_SEARCH) {
        uint32_t need = (d->g0 - 1) & SN_GMASK;
        if (sn_gdiff(need, (r->g_first - SN_TAIL) & SN_GMASK) < 0)
            return -1;
        if (sn_gdiff(need, keep) < 0)
            keep = need;
    }
    if (sn_gdiff(keep, d->base) > 0)
        d->base = keep;
    return 0;
}
