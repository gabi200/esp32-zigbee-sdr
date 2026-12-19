/*
 * Packet queue between the two DSP lanes and the USB endpoint.
 *
 * Each capture unit becomes one packet (see narrowband.h). Packets are
 * appended to a byte FIFO in unit order; core 0 drains the FIFO into the USB
 * Serial/JTAG endpoint from its idle loops. A packet that does not fit is
 * dropped whole, so the byte stream always stays aligned; the host sees the
 * gap in the packet's sample index.
 */
#include "stream.h"

#include "control.h"
#include "narrowband.h"
#include "board.h"
#include "platform.h"
#include "soc/usb_serial_jtag_reg.h"
#ifdef ESPDR_SNIFF154
#include "sniff154.h"
#include "sniff_bench.h"
#include "sniff154_link.h"
#endif

#ifdef ESPDR_SNIFF154
#define FIFO_BYTES 4096u /* frame records are short and rare: 20 of the longest fit */
#define PARTIAL_FLUSH_CYCLES 240000u /* send a partial USB packet after 1 ms without new records */
#else
#define FIFO_BYTES 12288u
#endif
#define USB_PACKET 64u
#define HEADER NB_HEADER_BYTES
#define STAGING_BYTES (HEADER + DSP_MAX_OUTPUTS * 4u)
#define CPU_CYCLES_PER_SECOND 240000000u
#define DRAIN_TIMEOUT_CYCLES (240u * 100000u) /* 100 ms without progress */

dsp_config stream_cfg = {.r2 = 4, .format = NB_FORMAT_CS8, .shift = 4};

#ifndef ESPDR_SNIFF154
static uint8_t staging[2][STAGING_BYTES] __attribute__((aligned(16)));
#endif
static uint8_t fifo[FIFO_BYTES] __attribute__((aligned(16)));

static struct {
    /* head_* are owned by whoever holds the commit turn, tail_* by core 0. */
    volatile uint32_t head_total, tail_total;
    uint32_t head_pos, tail_pos;
    volatile uint32_t commit_seq;
    volatile uint32_t dropped_units, fifo_peak;
    uint32_t dropped_halfword; /* saturating count carried in the packet header */
#ifdef ESPDR_SNIFF154
    volatile uint32_t last_activity; /* cycle count of the last record queued or packet sent (core 0 reads it) */
#endif
} q;

volatile uint32_t stream_slips; /* unit joins accepted with a small slip, see capture.c */
volatile uint32_t stream_abort; /* set by capture.c when a run has failed */

void stream_begin(void)
{
    q.head_total = q.tail_total = 0;
    q.head_pos = q.tail_pos = 0;
    q.commit_seq = 0;
    q.dropped_units = 0;
    q.fifo_peak = 0;
    stream_abort = 0;
    stream_slips = 0;
#ifdef ESPDR_SNIFF154
    sniff_begin();
#endif
    memory_barrier();
}

uint32_t stream_stat(unsigned index)
{
#ifdef ESPDR_SNIFF154
    if (index >= SN_STAT_CANDIDATES)
        return sniff_stat(index);
#endif
    switch (index) {
    case NB_STAT_DROPPED: return q.dropped_units;
    case NB_STAT_FIFO_PEAK: return q.fifo_peak;
    case NB_STAT_SLIPS: return stream_slips;
    default: return 0;
    }
}

unsigned stream_set(unsigned op, uint32_t value, uint32_t *effective)
{
#ifdef ESPDR_SNIFF154
    return sniff_set(op, value, effective);
#endif
    switch (op) {
    case NB_SET_DECIM:
        if (value < 2 || value > 4)
            return CTL_BAD_ARGUMENT;
        stream_cfg.r2 = value;
        *effective = stream_cfg.r2;
        return CTL_OK;
    case NB_SET_FORMAT:
        if (value > NB_FORMAT_CS8)
            return CTL_BAD_ARGUMENT;
        stream_cfg.format = value;
        *effective = stream_cfg.format;
        return CTL_OK;
    case NB_SET_OUTSHIFT:
        if (value > 12)
            return CTL_BAD_ARGUMENT;
        stream_cfg.shift = value;
        *effective = stream_cfg.shift;
        return CTL_OK;
    default:
        return CTL_UNKNOWN_OP;
    }
}

/* ---- USB ------------------------------------------------------------------------------ */

static inline uint32_t fifo_fill(void) { return q.head_total - q.tail_total; }

/*
 * Writes one packet if the endpoint has room. A full 64-byte packet waits for the hardware's IN-EMPTY status, which the
 * register description defines as "up to 64 bytes can be written now", and then writes all of it without polling in
 * between (the hardware flushes a full packet by itself): 4 us instead of 10 us, and 0.87 instead of 0.77 MB/s on the test host.
 * A shorter packet uses the byte-wise path and WR_DONE.
 */
static inline int usb_send_packet(const uint8_t *p, unsigned n)
{
    if (n == USB_PACKET) {
        if (!(REG(USB_SERIAL_JTAG_INT_RAW_REG) & USB_SERIAL_JTAG_SERIAL_IN_EMPTY_INT_RAW))
            return 0;
        REG(USB_SERIAL_JTAG_INT_CLR_REG) = USB_SERIAL_JTAG_SERIAL_IN_EMPTY_INT_CLR;
        for (unsigned i = 0; i < n; i++)
            REG(USB_SERIAL_JTAG_EP1_REG) = p[i];
        return 1;
    }
    if (!(REG(USB_SERIAL_JTAG_EP1_CONF_REG) & USB_SERIAL_JTAG_SERIAL_IN_EP_DATA_FREE))
        return 0;
    REG(USB_SERIAL_JTAG_INT_CLR_REG) = USB_SERIAL_JTAG_SERIAL_IN_EMPTY_INT_CLR; /* keep the status honest for the next packet */
    for (unsigned i = 0; i < n; i++) {
        while (!(REG(USB_SERIAL_JTAG_EP1_CONF_REG) & USB_SERIAL_JTAG_SERIAL_IN_EP_DATA_FREE)) {
        }
        REG(USB_SERIAL_JTAG_EP1_REG) = p[i];
    }
    REG(USB_SERIAL_JTAG_EP1_CONF_REG) = USB_SERIAL_JTAG_WR_DONE;
    return 1;
}

/* Bench modes for comparison (NB_BENCH, mode 1 and 2): the old byte-wise write with a DATA_FREE poll per byte, and one DATA_FREE check
 * followed by 64 writes. */
static inline int usb_send_polled(const uint8_t *p, unsigned n)
{
    if (!(REG(USB_SERIAL_JTAG_EP1_CONF_REG) & USB_SERIAL_JTAG_SERIAL_IN_EP_DATA_FREE))
        return 0;
    for (unsigned i = 0; i < n; i++) {
        while (!(REG(USB_SERIAL_JTAG_EP1_CONF_REG) & USB_SERIAL_JTAG_SERIAL_IN_EP_DATA_FREE)) {
        }
        REG(USB_SERIAL_JTAG_EP1_REG) = p[i];
    }
    REG(USB_SERIAL_JTAG_EP1_CONF_REG) = USB_SERIAL_JTAG_WR_DONE;
    return 1;
}

static inline int usb_send_free(const uint8_t *p, unsigned n)
{
    if (!(REG(USB_SERIAL_JTAG_EP1_CONF_REG) & USB_SERIAL_JTAG_SERIAL_IN_EP_DATA_FREE))
        return 0;
    for (unsigned i = 0; i < n; i++)
        REG(USB_SERIAL_JTAG_EP1_REG) = p[i];
    return 1;
}

static unsigned pump(unsigned min_bytes)
{
    uint32_t fill = fifo_fill();
    if (fill < min_bytes || fill == 0)
        return 0;
    if (!(REG(USB_SERIAL_JTAG_EP1_CONF_REG) & USB_SERIAL_JTAG_SERIAL_IN_EP_DATA_FREE))
        return 0;
    unsigned n = fill < USB_PACKET ? fill : USB_PACKET;
    uint8_t chunk[USB_PACKET];
    unsigned pos = q.tail_pos;
    for (unsigned i = 0; i < n; i++) {
        chunk[i] = fifo[pos];
        if (++pos == FIFO_BYTES)
            pos = 0;
    }
    if (!usb_send_packet(chunk, n))
        return 0;
    q.tail_pos = pos;
    memory_barrier();
    q.tail_total += n;
    return n;
}

#ifdef ESPDR_SNIFF154
/*
 * A short packet during a run: like the 64-byte path it waits for IN-EMPTY instead of polling per byte, so it never
 * blocks core 0 (usb_send_packet's short path may wait, which is only safe after the run).
 */
static int usb_send_short(const uint8_t *p, unsigned n)
{
    if (!(REG(USB_SERIAL_JTAG_INT_RAW_REG) & USB_SERIAL_JTAG_SERIAL_IN_EMPTY_INT_RAW))
        return 0;
    REG(USB_SERIAL_JTAG_INT_CLR_REG) = USB_SERIAL_JTAG_SERIAL_IN_EMPTY_INT_CLR;
    for (unsigned i = 0; i < n; i++)
        REG(USB_SERIAL_JTAG_EP1_REG) = p[i];
    REG(USB_SERIAL_JTAG_EP1_CONF_REG) = USB_SERIAL_JTAG_WR_DONE;
    return 1;
}

/* Full packets as usual; what is left goes out as a short packet once no record has come for a while. */
void stream_pump(void)
{
    uint32_t fill = fifo_fill();
    if (!fill)
        return;
    if (fill >= USB_PACKET) {
        if (pump(USB_PACKET))
            q.last_activity = cpu_cycles();
        return;
    }
    if (cpu_cycles() - q.last_activity < PARTIAL_FLUSH_CYCLES)
        return;
    uint8_t chunk[USB_PACKET];
    unsigned pos = q.tail_pos;
    for (unsigned i = 0; i < fill; i++) {
        chunk[i] = fifo[pos];
        if (++pos == FIFO_BYTES)
            pos = 0;
    }
    if (!usb_send_short(chunk, fill))
        return;
    q.tail_pos = pos;
    memory_barrier();
    q.tail_total += fill;
    q.last_activity = cpu_cycles();
}
#else
void stream_pump(void) { pump(USB_PACKET); }
#endif

void stream_finish(void)
{
    uint32_t since = cpu_cycles();
    while (fifo_fill()) {
        if (pump(1))
            since = cpu_cycles();
        else if (cpu_cycles() - since > DRAIN_TIMEOUT_CYCLES)
            break; /* host not reading: give up on the rest */
    }
}

/* ---- packets -------------------------------------------------------------------------- */

static inline __attribute__((always_inline)) void put16(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static inline __attribute__((always_inline)) void put32(uint8_t *p, uint32_t v)
{
    put16(p, v);
    put16(p + 2, v >> 16);
}

#ifndef ESPDR_SNIFF154
/*
 * Body of stream_unit() and stream_unit_core1(), inlined into both so core 1
 * runs its copy from its own instruction bank and never fetches from core 0's.
 * `core1` is a constant at each call site.
 */
static inline __attribute__((always_inline)) void unit_body(const unsigned core1, uint32_t sequence,
                                                            const uint32_t *cur, const uint32_t *prev,
                                                            unsigned first, unsigned count, uint32_t start,
                                                            uint32_t out_start)
{
    uint8_t *buf = staging[core1];
    void (*idle)(void) = core1 ? 0 : stream_pump;
    unsigned n = (core1 ? dsp_unit_core1 : dsp_unit)(&stream_cfg, cur, prev, first, count, start,
                                                     sequence != 0, buf + HEADER, idle);
    unsigned bytes_per = stream_cfg.format == NB_FORMAT_CS16 ? 4 : 2;
    unsigned payload = n * bytes_per;
    unsigned total = HEADER + payload;

    /* Wait for our turn: packets must enter the FIFO in sequence order. */
    while (q.commit_seq != sequence && !stream_abort) {
        if (!core1)
            stream_pump();
    }
    if (stream_abort)
        return;

    uint32_t dropped = q.dropped_units;
    buf[0] = NB_MAGIC0;
    buf[1] = NB_MAGIC1;
    put16(buf + 2, stream_cfg.format | (stream_cfg.r2 << 8));
    put16(buf + 4, n);
    put16(buf + 6, dropped > 0xFFFF ? 0xFFFF : dropped);
    put32(buf + 8, sequence);
    put32(buf + 12, out_start);
    put16(buf + 16, stream_cfg.shift);
    uint32_t sum = 0;
    for (unsigned i = 0; i < HEADER - 2; i += 2)
        sum += buf[i] | (buf[i + 1] << 8);
    put16(buf + HEADER - 2, 0xFFFFu - (sum & 0xFFFFu));

    uint32_t fill = fifo_fill();
    if (FIFO_BYTES - fill >= total) {
        unsigned pos = q.head_pos;
        unsigned part = FIFO_BYTES - pos < total ? FIFO_BYTES - pos : total;
        for (unsigned i = 0; i < part; i++)
            fifo[pos + i] = buf[i];
        for (unsigned i = part; i < total; i++)
            fifo[i - part] = buf[i];
        pos += total;
        if (pos >= FIFO_BYTES)
            pos -= FIFO_BYTES;
        q.head_pos = pos;
        memory_barrier();
        q.head_total += total;
        if (fill + total > q.fifo_peak)
            q.fifo_peak = fill + total;
    } else {
        q.dropped_units++;
    }
    memory_barrier();
    q.commit_seq = sequence + 1;
}

void stream_unit(uint32_t sequence, const uint32_t *cur, const uint32_t *prev, unsigned first, unsigned count,
                 uint32_t start, uint32_t out_start)
{
    unit_body(0, sequence, cur, prev, first, count, start, out_start);
}

void CORE1_CODE stream_unit_core1(uint32_t sequence, const uint32_t *cur, const uint32_t *prev, unsigned first,
                                  unsigned count, uint32_t start, uint32_t out_start)
{
    unit_body(1, sequence, cur, prev, first, count, start, out_start);
}


#ifdef PROFILE
volatile uint32_t dsp_prof[4]; /* cycles per section of dsp_unit(), see dsp.c */
#endif
volatile uint32_t dsp_scalar_only;
/* ---- decimator timing ------------------------------------------------------------------ */

/* Runs outside a capture, on banks 0 and 1 (bank 3 holds the ROM's working memory). */
uint32_t stream_dsp_bench(uint32_t arg)
{
    if (arg & NB_DSP_VERIFY) { /* bytes that differ between the plain C and the SIMD FIR */
        uint32_t *c = (uint32_t *)CAPTURE_BANK_BASE, *p = (uint32_t *)(CAPTURE_BANK_BASE + CAPTURE_BANK_BYTES);
        uint32_t sd = 777;
        for (unsigned i = 0; i < DSP_RING_PAIRS; i++) {
            sd = sd * 1664525u + 1013904223u; c[i] = (sd >> 8) & 0xFFFFFu;
            sd = sd * 1664525u + 1013904223u; p[i] = (sd >> 8) & 0xFFFFFu;
        }
        uint8_t *ref = (uint8_t *)(CAPTURE_BANK_BASE + 2 * CAPTURE_BANK_BYTES);
        dsp_config vc = {.r2 = arg & 15, .format = (arg >> 4) & 1, .shift = 4};
        dsp_scalar_only = 1;
        unsigned n0 = (arg & 0x100 ? dsp_unit_core1 : dsp_unit)(&vc, c, p, 0, 16000, 0, 1, ref, 0);
        dsp_scalar_only = 0;
        unsigned n1 = (arg & 0x100 ? dsp_unit_core1 : dsp_unit)(&vc, c, p, 0, 16000, 0, 1, staging[0] + HEADER, 0);
        uint32_t bad = n0 != n1;
        for (unsigned i = 0; i < n0 * (vc.format ? 2 : 4) && i < DSP_MAX_OUTPUTS * 4; i++)
            bad += ref[i] != staging[0][HEADER + i];
        return bad;
    }
#ifdef PROFILE
    if (arg & NB_DSP_PROFILE_RESET)
        dsp_prof[0] = dsp_prof[1] = dsp_prof[2] = 0;
    if ((arg & 0xF000) == NB_DSP_PROFILE)
        return dsp_prof[(arg >> 4) & 3];
#endif
    uint32_t *cur = (uint32_t *)CAPTURE_BANK_BASE, *prev = (uint32_t *)(CAPTURE_BANK_BASE + CAPTURE_BANK_BYTES);
    uint32_t seed = 12345;
    for (unsigned i = 0; i < DSP_RING_PAIRS; i++) {
        seed = seed * 1664525u + 1013904223u;
        cur[i] = (seed >> 8) & 0xFFFFFu;
        seed = seed * 1664525u + 1013904223u;
        prev[i] = (seed >> 8) & 0xFFFFFu;
    }
    memory_barrier();
    dsp_config c = {.r2 = arg & 15, .format = (arg >> 4) & 15, .shift = 4};
    uint32_t t0 = cpu_cycles();
    (arg & 0x100 ? dsp_unit_core1 : dsp_unit)(&c, cur, prev, 0, 16000, 0, 1, staging[0] + HEADER, 0);
    return cpu_cycles() - t0;
}

#else /* ESPDR_SNIFF154 */

/* ---- 802.15.4 sniffer ------------------------------------------------------------------------------------------ */

static sn_slot slots[2] __attribute__((aligned(16))); /* one per lane: a unit's u, from its lane stage to its commit */
static sn_decoder dec;
static sn_config sn_cfg = {.u_shift = 15, .thresh = 16, .floor = 64};
static unsigned sn_channel = 11;
static struct {
    uint32_t dropped, errors, commit_max, status_units, frames_lost;
    uint32_t lane_max[2], wait_max[2]; /* longest lane stage and wait for the commit turn, per core */
    uint32_t windows_cut;              /* search windows skipped at the lane's deadline */
} sq;

void sniff_begin(void)
{
    sn_decoder_init(&dec, &sn_cfg);
    sq.dropped = sq.errors = sq.commit_max = sq.status_units = sq.frames_lost = 0;
    sq.lane_max[0] = sq.lane_max[1] = sq.wait_max[0] = sq.wait_max[1] = 0;
    sq.windows_cut = 0;
    q.last_activity = cpu_cycles();
}

uint32_t sniff_stat(unsigned index)
{
    switch (index) {
    case SN_STAT_CANDIDATES: return dec.stats.candidates;
    case SN_STAT_CONFIRMED: return dec.stats.confirmed;
    case SN_STAT_SFD: return dec.stats.sfd;
    case SN_STAT_FRAMES: return dec.stats.frames;
    case SN_STAT_FCS_FAIL: return dec.stats.fcs_fail;
    case SN_STAT_DROPPED: return sq.dropped;
    case SN_STAT_ERRORS: return sq.errors;
    case SN_STAT_COMMIT_MAX: return sq.commit_max;
    case SN_STAT_LANE_MAX0: return sq.lane_max[0];
    case SN_STAT_LANE_MAX1: return sq.lane_max[1];
    case SN_STAT_WAIT_MAX0: return sq.wait_max[0];
    case SN_STAT_WAIT_MAX1: return sq.wait_max[1];
    case SN_STAT_WINDOWS_CUT: return sq.windows_cut;
    case SN_STAT_FRAMES_LOST: return dec.stats.frames_lost;
    default: return 0;
    }
}

unsigned sniff_set(unsigned op, uint32_t value, uint32_t *effective)
{
    switch (op) {
    case SN_SET_CHANNEL:
        if (value < 11 || value > 26)
            return CTL_BAD_ARGUMENT;
        sn_channel = value;
        *effective = value;
        return CTL_OK;
    case SN_SET_SHIFT:
        if ((value & 0xFF) > SN_SHIFT_MAX || (value & ~(0xFFu | SN_SHIFT_FIXED)))
            return CTL_BAD_ARGUMENT;
        sn_cfg.u_shift = value & 0xFF;
        sn_cfg.fixed = (value & SN_SHIFT_FIXED) != 0;
        *effective = value;
        return CTL_OK;
    case SN_SET_THRESH:
        if ((value & 0xFF) < 1 || (value & 0xFF) > 32)
            return CTL_BAD_ARGUMENT;
        sn_cfg.thresh = value & 0xFF;
        sn_cfg.floor = value >> 8;
        *effective = value;
        return CTL_OK;
    default:
        return CTL_UNKNOWN_OP;
    }
}

/* Appends a record; only the core that holds the commit turn calls it. Dropped whole if it does not fit. */
static inline __attribute__((always_inline)) void put_record(uint8_t *rec, unsigned total)
{
    uint32_t sum = 0;
    for (unsigned i = 0; i < SN_HEADER_BYTES - 2; i += 2)
        sum += rec[i] | (rec[i + 1] << 8);
    put16(rec + SN_HEADER_BYTES - 2, 0xFFFFu - (sum & 0xFFFFu));
    uint32_t fill = fifo_fill();
    if (FIFO_BYTES - fill < total) {
        sq.dropped++;
        return;
    }
    unsigned pos = q.head_pos;
    for (unsigned i = 0; i < total; i++) {
        fifo[pos] = rec[i];
        if (++pos == FIFO_BYTES)
            pos = 0;
    }
    q.head_pos = pos;
    memory_barrier();
    q.head_total += total;
    if (fill + total > q.fifo_peak)
        q.fifo_peak = fill + total;
    q.last_activity = cpu_cycles();
}

static inline __attribute__((always_inline)) uint32_t sat16(uint32_t v) { return v > 0xFFFF ? 0xFFFF : v; }
static inline __attribute__((always_inline)) uint32_t clamp16(int32_t v)
{
    return (uint32_t)(v > 32767 ? 32767 : v < -32768 ? -32768 : v) & 0xFFFF;
}

/* 256 * m / b for m <= b, by shift and subtract (core 1 must not call the ROM's division). */
static inline __attribute__((always_inline)) unsigned ratio8(uint32_t m, uint32_t b)
{
    if (!b)
        return 0;
    uint32_t r = m;
    unsigned v = 0;
    for (unsigned i = 0; i < 8; i++) {
        r <<= 1;
        v <<= 1;
        if (r >= b) {
            r -= b;
            v |= 1;
        }
    }
    return v;
}

static inline __attribute__((always_inline)) void sniff_body(const unsigned core1, uint32_t sequence,
                                                             const uint32_t *cur, const uint32_t *prev, unsigned first,
                                                             unsigned count, uint32_t start, unsigned slip)
{
    sn_slot *s = &slots[core1];
    uint32_t tl = cpu_cycles();
    (core1 ? sn_lane_core1 : sn_lane)(&sn_cfg, cur, prev, first, count, start, slip, sequence != 0, s,
                                      core1 ? 0 : stream_pump);
    uint32_t tw = cpu_cycles();
    if (tw - tl > sq.lane_max[core1])
        sq.lane_max[core1] = tw - tl;

    while (q.commit_seq != sequence && !stream_abort) {
        if (!core1)
            stream_pump();
    }
    if (stream_abort)
        return;
    if (cpu_cycles() - tw > sq.wait_max[core1])
        sq.wait_max[core1] = cpu_cycles() - tw;

    uint32_t t0 = cpu_cycles();
    sq.windows_cut += s->windows_cut;
    if ((core1 ? sn_decoder_feed_core1 : sn_decoder_feed)(&dec, s)) {
        /* an inconsistency: start over from this unit (dec.stats are kept) */
        sq.errors++;
        dec.have_data = 0;
        dec.state = SN_SEARCH;
        dec.pend_count = 0;
        dec.resume_valid = 0;
        dec.nframes = 0;
    }
    uint32_t dropped = sat16(sq.dropped);
    for (unsigned f = 0; f < dec.nframes; f++) {
        const sn_frame *fr = &dec.frames[f];
        uint8_t rec[SN_HEADER_BYTES + 127];
        rec[0] = SN_MAGIC0;
        rec[1] = SN_MAGIC_FRAME;
        put16(rec + 2, fr->length | (fr->fcs_ok ? SN_FLAG_FCS_OK : 0) | (fr->saturated ? SN_FLAG_SATURATED : 0));
        put32(rec + 4, 4u * fr->g_sfd_end + 3u);
        put16(rec + 8, sn_channel | ratio8(fr->margin_sum, fr->best_sum) << 8);
        put32(rec + 10, fr->power);
        put16(rec + 14, clamp16(fr->p_re));
        put16(rec + 16, clamp16(fr->p_im));
        put16(rec + 18, (fr->symbols & 0xFFF) | (fr->timing_moves > 15 ? 15 : fr->timing_moves) << 12);
        put16(rec + 20, dropped);
        for (unsigned k = 0; k < fr->length; k++)
            rec[SN_HEADER_BYTES + k] = fr->psdu[k];
        put_record(rec, SN_HEADER_BYTES + fr->length);
    }
    if (++sq.status_units >= SN_STATUS_UNITS) {
        sq.status_units = 0;
        uint32_t noise = 0xFFFFFFFFu;
        for (unsigned b = 1; b + 1 < s->nblocks; b++) /* whole blocks only */
            if (s->power[b] < noise)
                noise = s->power[b];
        uint8_t rec[SN_HEADER_BYTES];
        rec[0] = SN_MAGIC0;
        rec[1] = SN_MAGIC_STATUS;
        put32(rec + 2, sequence);
        put16(rec + 6, dec.stats.candidates);
        put16(rec + 8, dec.stats.confirmed);
        put16(rec + 10, dec.stats.sfd);
        put16(rec + 12, dec.stats.frames);
        put16(rec + 14, dec.stats.fcs_fail);
        put16(rec + 16, sat16(noise));
        put16(rec + 18, sat16(s->saturated));
        put16(rec + 20, dropped);
        put_record(rec, SN_HEADER_BYTES);
    }
    uint32_t spent = cpu_cycles() - t0;
    if (spent > sq.commit_max)
        sq.commit_max = spent;
    memory_barrier();
    q.commit_seq = sequence + 1;
}

void sniff_unit(uint32_t sequence, const uint32_t *cur, const uint32_t *prev, unsigned first, unsigned count,
                uint32_t start, unsigned slip)
{
    sniff_body(0, sequence, cur, prev, first, count, start, slip);
}

void CORE1_CODE sniff_unit_core1(uint32_t sequence, const uint32_t *cur, const uint32_t *prev, unsigned first,
                                 unsigned count, uint32_t start, unsigned slip)
{
    sniff_body(1, sequence, cur, prev, first, count, start, slip);
}

/* ---- on-chip test (SN_DSPBENCH): three units of the test signal in banks 0..2 (bank 3 holds the ROM's data) ---- */

/* Bench-only code runs outside captures: it lives in the free instruction RAM after the vectors (Makefile, .cold_text). */
#ifdef __XTENSA__
#define BENCH_CODE __attribute__((section(".cold_text")))
#else
#define BENCH_CODE
#endif
BENCH_CODE static uint32_t bench_lane(int core1, unsigned b, unsigned have_prev, sn_slot *s)
{
    uint32_t *cur = (uint32_t *)(CAPTURE_BANK_BASE + b * CAPTURE_BANK_BYTES);
    uint32_t *prev = (uint32_t *)(CAPTURE_BANK_BASE + ((b + 3) & 3) * CAPTURE_BANK_BYTES);
    unsigned first = (b * SN_BENCH_UNIT) & (SN_BENCH_RING - 1);
    uint32_t t0 = cpu_cycles();
    (core1 ? sn_lane_core1 : sn_lane)(&sn_cfg, cur, prev, first, SN_BENCH_UNIT, b * SN_BENCH_UNIT, 0, have_prev, s, 0);
    return cpu_cycles() - t0;
}

BENCH_CODE static uint32_t bench_feed(int core1, const sn_slot *s, unsigned *good)
{
    uint32_t t0 = cpu_cycles();
    int rc = (core1 ? sn_decoder_feed_core1 : sn_decoder_feed)(&dec, s);
    uint32_t spent = cpu_cycles() - t0;
    if (rc)
        sq.errors++;
    for (unsigned f = 0; f < dec.nframes; f++)
        *good += dec.frames[f].fcs_ok && dec.frames[f].length == SN_BENCH_PSDU;
    return spent;
}

#ifdef PROFILE
volatile uint32_t sn_prof[4], sn_prof_max[4];
static uint32_t sn_dbg[4]; /* VERIFY: first difference in u (index | parity << 16), its two values, kinds */
#endif

BENCH_CODE static void bench_signal(int noise)
{
    uint32_t seed = 12345;
    for (unsigned b = 0; b < 3; b++)
        sn_bench_fill((uint32_t *)(CAPTURE_BANK_BASE + b * CAPTURE_BANK_BYTES), (b * SN_BENCH_UNIT) & (SN_BENCH_RING - 1),
                      SN_BENCH_UNIT, b * SN_BENCH_UNIT, noise, &seed);
    memory_barrier();
}

/* Entries and results that differ between the plain C and the SIMD lane stage, for unit 1 of the test signal; and
 * between the decoder fed by either (the SIMD correlations). */
BENCH_CODE static uint32_t bench_verify(int core1, int noise)
{
    bench_signal(noise);
    uint32_t bad = 0;
    sn_stats st[2];
    for (unsigned pass = 0; pass < 2; pass++) {
        int c1 = pass ? core1 : 0; /* the plain C paths are only in core 0's copy */
        sn_scalar_only = pass == 0;
        sn_decoder_init(&dec, &sn_cfg);
        unsigned good = 0;
        bench_lane(c1, 0, 0, &slots[1]); /* the decoder reads only the slot it is fed */
        bench_feed(c1, &slots[1], &good);
        bench_lane(c1, 1, 1, &slots[pass]);
        bench_feed(c1, &slots[pass], &good);
        st[pass] = dec.stats;
    }
    sn_scalar_only = 0;
    const sn_slot *a = &slots[0], *c = &slots[1];
    for (unsigned p = 0; p < 2; p++)
        for (unsigned k = 0; k < SN_SLOT_HALF - 48; k++)
        {
            unsigned d = (a->re[p][k] != c->re[p][k]) + (a->im[p][k] != c->im[p][k]) + (a->ab[p][k] != c->ab[p][k]);
#ifdef PROFILE
            if (d && !sn_dbg[3]++) {
                sn_dbg[0] = k | p << 16;
                sn_dbg[1] = (uint8_t)a->re[p][k] | (uint8_t)a->im[p][k] << 8 | (uint32_t)a->ab[p][k] << 16;
                sn_dbg[2] = (uint8_t)c->re[p][k] | (uint8_t)c->im[p][k] << 8 | (uint32_t)c->ab[p][k] << 16;
            }
#endif
            bad += d;
        }
    bad += (a->ncand != c->ncand) + (a->saturated != c->saturated) + (a->n != c->n);
    for (unsigned k = 0; k < a->ncand && k < SN_CANDIDATES_MAX; k++)
        bad += a->cand[k] != c->cand[k];
    for (unsigned k = 0; k < a->nblocks && k < SN_MAX_BLOCKS; k++)
        bad += a->power[k] != c->power[k];
    const uint32_t *x = (const uint32_t *)&st[0], *y = (const uint32_t *)&st[1];
    for (unsigned k = 0; k < sizeof(sn_stats) / 4; k++)
        bad += x[k] != y[k];
    return bad;
}

BENCH_CODE uint32_t sniff_bench(uint32_t arg)
{
    unsigned what = arg & 15;
#ifdef PROFILE
    if (what >= 8 && what < 12) /* the profile of the last timed lane stage: unpack, filter and u, search */
        return sn_prof[what - 8];
    if (what >= 12)
#ifdef PROFILE
        return sn_prof_max[what - 12];
#else
        return sn_dbg[what - 12];
#endif
#endif
    int core1 = (arg & SN_BENCH_CORE1) != 0;
    if (what == SN_BENCH_VERIFY) { /* the test frame, strong noise, and that noise scaled up until most of it saturates */
        uint32_t bad = bench_verify(core1, 0) + bench_verify(core1, 1);
        sn_config keep = sn_cfg;
        sn_cfg.u_shift = 11; /* the smallest scaling of the SIMD path, the same for every block */
        sn_cfg.fixed = 1;
        bad += bench_verify(core1, 1);
        sn_cfg = keep;
        return bad;
    }
    int noise = what == SN_BENCH_LANE_NOISE || what == SN_BENCH_DECODER_NOISE;
    bench_signal(noise);
    sn_decoder_init(&dec, &sn_cfg);
    unsigned good = 0;
    bench_lane(core1, 0, 0, &slots[0]);
    bench_feed(core1, &slots[0], &good);
#ifdef PROFILE
    sn_prof[0] = sn_prof[1] = sn_prof[2] = sn_prof[3] = 0;
    sn_prof_max[0] = 0;
#endif
    uint32_t lane = bench_lane(core1, 1, 1, &slots[1]);
#ifdef PROFILE
    uint32_t keep[4] = {sn_prof[0], sn_prof[1], sn_prof[2], sn_prof[3]};
#endif
    unsigned cands = slots[1].ncand;
    uint32_t decode = bench_feed(core1, &slots[1], &good);
    bench_lane(core1, 2, 1, &slots[0]);
    bench_feed(core1, &slots[0], &good);
#ifdef PROFILE
    sn_prof[0] = keep[0];
    sn_prof[1] = keep[1];
    sn_prof[2] = keep[2];
    sn_prof[3] = keep[3];
#endif
    switch (what) {
    case SN_BENCH_LANE:
    case SN_BENCH_LANE_NOISE: return lane;
    case SN_BENCH_DECODER:
    case SN_BENCH_DECODER_NOISE: return decode;
    case SN_BENCH_FRAMES: return good;
    case SN_BENCH_CANDIDATES: return cands;
    default: return 0;
    }
}

#endif /* ESPDR_SNIFF154 */

/* ---- throughput test ------------------------------------------------------------------ */

/* Streams 64-byte blocks (0xBE, 0xEF, 16-bit counter, ...) as fast as the host takes them. */
uint32_t stream_bench(unsigned seconds, unsigned mode)
{
    const uint32_t second = CPU_CYCLES_PER_SECOND;
    uint32_t sent = 0, counter = 0;
    uint32_t second_start = cpu_cycles(), last_progress = second_start;
    unsigned elapsed = 0;
    uint8_t block[USB_PACKET];
    while (!serial_rx_pending()) {
        uint32_t now = cpu_cycles();
        if (now - second_start >= second) {
            second_start += second;
            if (++elapsed == seconds)
                break;
        }
        if (now - last_progress > DRAIN_TIMEOUT_CYCLES * 5)
            break;
        block[0] = 0xBE;
        block[1] = 0xEF;
        put16(block + 2, counter);
        for (unsigned i = 4; i < USB_PACKET; i++)
            block[i] = (uint8_t)(i * 3 + counter);
        int sent_one = mode == 0 ? usb_send_packet(block, USB_PACKET)
                       : mode == 1 ? usb_send_polled(block, USB_PACKET)
                                   : usb_send_free(block, USB_PACKET);
        if (sent_one) {
            counter++;
            sent += USB_PACKET;
            last_progress = cpu_cycles();
        }
    }
    return sent;
}
