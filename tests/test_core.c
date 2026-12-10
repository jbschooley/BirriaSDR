/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Luigi C.
 */
#include "internal.h"
#include "chips/mt7921.h"
#include "chips/mt7921_image.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #test); exit(1); } } while (0)

/* Count parser deliveries without depending on DSP or external USB hardware. */
static int payload(void *context, const uint8_t *raw)
{
    unsigned *count = context;
    int16_t iq[BS_PACKET_SAMPLES * 2];
    CHECK(bs_decode_iq(raw, iq, BS_PACKET_SAMPLES) == 0);
    ++*count;
    return 0;
}

/* Construct a protocol fixture independently of any USB transfer boundaries. */
static void make_frame(uint8_t frame[BS_FRAME_BYTES], uint32_t sequence)
{
    memset(frame, 0, BS_FRAME_BYTES);
    bs_put_le32(frame, 0x38000000u | (BS_FRAME_BYTES - 4));
    bs_put_le32(frame + 24, 0x38000014u + BS_PAYLOAD_BYTES);
    frame[28] = 0xed;
    frame[32] = 0xf5;
    bs_put_le32(frame + 36, sequence);
    bs_put_le32(frame + 40, 0x12345678);
    bs_put_le32(frame + BS_HEADER_BYTES - 4, 0xffffffff); /* The bytes past RXD0's length are not I/Q. */
}

/* Every split point must produce exactly one packet, including bytewise headers.
 * Then verify gaps, stale nonces, duplicates, truncation and malformed lengths.
 */
static void test_framing(void)
{
    uint8_t frame[BS_FRAME_BYTES];
    make_frame(frame, 0);
    for (size_t split = 0; split <= sizeof(frame); ++split) {
        unsigned count = 0;
        struct bs_framer f = {.nonce = 0x12345678, .payload = payload, .context = &count};
        CHECK(bs_framer_feed(&f, frame, split) == 0);
        CHECK(bs_framer_feed(&f, frame + split, sizeof(frame) - split) == 0);
        CHECK(bs_framer_finish(&f, 1) == 0 && count == 1);
        CHECK(bs_framer_feed(&f, frame, sizeof(frame)) == BIRRIASDR_ERROR_PROTOCOL);
    }
    for (unsigned kind = 0; kind < 4; ++kind) {
        unsigned count = 0;
        struct bs_framer f = {.nonce = 0x12345678, .payload = payload, .context = &count};
        make_frame(frame, 0);
        if (kind == 0) frame[36] = 1;
        if (kind == 1) frame[40] ^= 1;
        if (kind == 2) frame[0] = 0;
        if (kind == 3) frame[32] = 0xf4;
        CHECK(bs_framer_feed(&f, frame, sizeof(frame)) == BIRRIASDR_ERROR_PROTOCOL);
        CHECK(count == 0);
    }
    {
        unsigned count = 0;
        struct bs_framer f = {.nonce = 0x12345678, .payload = payload, .context = &count};
        make_frame(frame, 0);
        CHECK(bs_framer_feed(&f, frame, sizeof(frame) - 1) == 0);
        CHECK(bs_framer_finish(&f, 1) == BIRRIASDR_ERROR_PROTOCOL);
    }
}

struct gap_observation { unsigned count; uint32_t state; uint64_t packets; };

/* Markers carry no samples and must precede the next packet at this sequence. */
static int observe_gap(void *context, uint32_t state, uint64_t packets)
{
    struct gap_observation *o = context;
    ++o->count;
    o->state = state;
    o->packets = packets;
    return 0;
}

/* Exercise every marker split, strict readers, duplicates, missing markers,
 * invalid reasons and both wrapping counters. A marker never advances the
 * data packet count or bypasses the acquisition nonce check.
 */
static void test_gap_events(void)
{
    uint8_t marker[48] = {0};
    bs_put_le32(marker, 0x3800002c);
    bs_put_le32(marker + 8, 9);
    bs_put_le32(marker + 12, 1);
    bs_put_le32(marker + 24, 0x38000014);
    marker[28] = 0xed;
    marker[32] = 0xf6;
    bs_put_le32(marker + 36, 3);
    bs_put_le32(marker + 40, 0x12345678);
    for (size_t split = 0; split <= sizeof(marker); ++split) {
        struct gap_observation o = {0};
        struct bs_framer f = {.nonce = 0x12345678, .packets = 3,
                              .gap = observe_gap, .context = &o};
        CHECK(bs_framer_feed(&f, marker, split) == 0);
        CHECK(bs_framer_feed(&f, marker + split, sizeof(marker) - split) == 0);
        CHECK(o.count == 1 && o.state == 9 && o.packets == 3);
        CHECK(f.packets == 3 && f.gaps == 1 && bs_framer_finish(&f, 3) == 0);
        CHECK(bs_framer_feed(&f, marker, sizeof(marker)) == BIRRIASDR_ERROR_PROTOCOL);
    }
    const unsigned corrupt[] = {8, 12, 24, 28, 32, 36, 40};
    for (unsigned n = 0; n < sizeof(corrupt) / sizeof(corrupt[0]); ++n) {
        struct gap_observation o = {0};
        struct bs_framer f = {.nonce = 0x12345678, .packets = 3,
                              .gap = observe_gap, .context = &o};
        marker[corrupt[n]] ^= 2;
        CHECK(bs_framer_feed(&f, marker, sizeof(marker)) == BIRRIASDR_ERROR_PROTOCOL);
        CHECK(!o.count);
        marker[corrupt[n]] ^= 2;
    }
    struct bs_framer strict = {.nonce = 0x12345678, .packets = 3};
    CHECK(bs_framer_feed(&strict, marker, sizeof(marker)) == BIRRIASDR_ERROR_PROTOCOL);
    struct gap_observation o = {0};
    struct bs_framer f = {.nonce = 0x12345678, .packets = UINT64_C(1) << 32,
                          .gaps = UINT32_MAX, .gap = observe_gap, .context = &o};
    bs_put_le32(marker + 8, 8);
    bs_put_le32(marker + 12, 0);
    bs_put_le32(marker + 36, 0);
    CHECK(bs_framer_feed(&f, marker, sizeof(marker)) == 0);
    CHECK(o.count == 1 && o.state == 8 && o.packets == (UINT64_C(1) << 32));
    CHECK(f.gaps == 0);
}

/* Known signed extrema catch I/Q reversal, sign-extension and accidental scaling. */
static void test_samples(void)
{
    uint8_t raw[8] = {0xff, 0x1f, 0x00, 0x20, 0xff, 0x3f, 0x01, 0x00};
    int16_t iq[4];
    CHECK(bs_decode_iq(raw, iq, 2) == 0);
    CHECK(iq[0] == -8192 && iq[1] == 8191 && iq[2] == 1 && iq[3] == -1);
    raw[7] = 0x40;
    CHECK(bs_decode_iq(raw, iq, 2) == BIRRIASDR_ERROR_PROTOCOL);
}

/* The 20 MSps packer keeps two samples and two zero words per 16-byte record. */
static void test_halved_samples(void)
{
    uint8_t raw[32] = {0};
    int16_t iq[8];
    raw[0] = 0xff; raw[1] = 0x1f; raw[2] = 0x00; raw[3] = 0x20;  /* I -8192, Q 8191 */
    raw[4] = 0xff; raw[5] = 0x3f; raw[6] = 0x01; raw[7] = 0x00;  /* I 1, Q -1 */
    raw[16] = 0x05; raw[22] = 0x07;                              /* Q 5, then I 7 */
    CHECK(bs_decode_iq_halved(raw, iq, 8) == 0);
    CHECK(iq[0] == -8192 && iq[1] == 8191 && iq[2] == 1 && iq[3] == -1);
    CHECK(iq[4] == 0 && iq[5] == 5 && iq[6] == 7 && iq[7] == 0);
    CHECK(bs_decode_iq_halved(raw, iq, 6) == BIRRIASDR_ERROR_INVALID);
    raw[9] = 0x01;                                               /* non-zero padding */
    CHECK(bs_decode_iq_halved(raw, iq, 8) == BIRRIASDR_ERROR_PROTOCOL);
    raw[9] = 0;
    raw[7] = 0x40;                                               /* invalid sample bits */
    CHECK(bs_decode_iq_halved(raw, iq, 8) == BIRRIASDR_ERROR_PROTOCOL);
}

/* Mode 3 adaptive cs8 samples pack Q then I as int8_t bytes. */
static void test_cs8_samples(void)
{
    const uint8_t raw[6] = {
        0x80u, 0x7fu, /* Q=-128, I=127 */
        0xffu, 0x01u, /* Q=-1, I=1 */
        0x00u, 0xd8u  /* Q=0, I=-40 */
    };
    int16_t iq[6];
    CHECK(bs_decode_iq_cs8(raw, iq, 3, 0) == 0);
    CHECK(iq[0] == 127 && iq[1] == -128 && iq[2] == 1 && iq[3] == -1 && iq[4] == -40 && iq[5] == 0);
    CHECK(bs_decode_iq_cs8(raw, iq, 3, 6) == 0);
    CHECK(iq[0] == 8128 && iq[1] == -8192 && iq[2] == 64 && iq[3] == -64 && iq[4] == -2560 && iq[5] == 0);
    CHECK(bs_decode_iq_cs8(raw, iq, 3, 7) == BIRRIASDR_ERROR_INVALID);
}

/* A start acknowledgment may arrive fragmented beside sample events. Reject
 * duplicate/nonzero ACKs and carry packet sequence through its wire rollover.
 */
static void test_events(void)
{
    uint8_t ack[40] = {0}, frame[BS_FRAME_BYTES];
    unsigned count = 0;
    struct bs_framer framer = {.nonce = 0x12345678, .payload = payload, .context = &count};
    bs_put_le32(ack, 0x38000024);
    ack[28] = 1;
    CHECK(bs_framer_feed(&framer, ack, 17) == 0);
    CHECK(bs_framer_feed(&framer, ack + 17, 23) == 0);
    make_frame(frame, 0);
    CHECK(bs_framer_feed(&framer, frame, sizeof(frame)) == 0);
    CHECK(framer.acknowledgements == 1 && count == 1);
    CHECK(bs_framer_feed(&framer, ack, sizeof(ack)) == BIRRIASDR_ERROR_PROTOCOL);
    framer = (struct bs_framer){.nonce = 0x12345678, .payload = payload, .context = &count};
    ack[32] = 1;
    CHECK(bs_framer_feed(&framer, ack, sizeof(ack)) == BIRRIASDR_ERROR_PROTOCOL);
    framer = (struct bs_framer){.nonce = 0x12345678, .payload = payload, .context = &count,
                              .packets = UINT32_MAX};
    make_frame(frame, UINT32_MAX);
    CHECK(bs_framer_feed(&framer, frame, sizeof(frame)) == 0);
    make_frame(frame, 0);
    CHECK(bs_framer_feed(&framer, frame, sizeof(frame)) == 0);
    CHECK(bs_framer_finish(&framer, UINT64_C(4294967297)) == 0);
}

/* Every signed 14-bit component must survive decode, including both extrema.
 * Complement Q so reversing the two components cannot accidentally pass.
 */
static void test_all_sample_values(void)
{
    uint8_t raw[4];
    int16_t iq[2];
    for (uint32_t value = 0; value < 16384; ++value) {
        uint32_t q = 16383 - value;
        int expected_i = value < 8192 ? (int)value : (int)value - 16384;
        int expected_q = q < 8192 ? (int)q : (int)q - 16384;
        bs_put_le32(raw, value << 16 | q);
        CHECK(bs_decode_iq(raw, iq, 1) == 0);
        CHECK(iq[0] == expected_i && iq[1] == expected_q);
    }
}

/* Verify the embedded original image's PDA trailer, independently of USB ROM. */
static void test_image(void)
{
    uint32_t state = 0;
    CHECK(sizeof(mt7921_image) > 0 && sizeof(mt7921_image) <= 4096 && sizeof(mt7921_image) % 16 == 0);
    for (size_t i = 0; i < sizeof(mt7921_image); i += 4) {
        uint32_t bits = state & 0x10921111, parity = 0;
        while (bits) { parity ^= bits & 1; bits >>= 1; }
        state = (state >> 1) ^ parity << 31 ^ bs_get_le32(mt7921_image + i);
    }
    CHECK(state == 0);
}

/* Unsupported chip/control paths must fail without USB access or pretend values. */
static void test_api(void)
{
    birriasdr_dev_t dev = {0};
    const struct bs_usb_id *id = bs_lookup_id(0x0e8d, 0x7925);
    struct birriasdr_gain gain = {2, 8, 0};
    uint64_t minimum, maximum;
    atomic_init(&dev.run_state, BS_IDLE);
    CHECK(pthread_mutex_init(&dev.control_mutex, NULL) == 0);
    dev.backend = &bs_mt7921_backend;
    dev.frequency = dev.backend->default_frequency;
    dev.rate = dev.backend->default_rate;
    CHECK(id && id->backend->chipset == BIRRIASDR_CHIP_MT7925 && !id->qualified);
    CHECK(id->backend->prepare(&dev, 0) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_tuner_gain(&dev, 100) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_agc_mode(&dev, 1) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_tuner_bandwidth(&dev, 40000000) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_center_freq(&dev, UINT64_C(3000000000)) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_center_freq(&dev, UINT64_C(4499999999)) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_center_freq(&dev, UINT64_C(6615000001)) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_center_freq(&dev, UINT64_C(6455000000)) == 0);
    CHECK(birriasdr_set_center_freq(&dev, UINT64_C(5180000000)) == 0);
    CHECK(birriasdr_get_center_freq(&dev) == UINT64_C(5180000000));
    CHECK(birriasdr_get_tuning_range(&dev, &minimum, &maximum) == 0);
    CHECK(minimum == UINT64_C(2156000000) && maximum == UINT64_C(6615000000));
    CHECK(birriasdr_get_tuning_band(&dev, 1, &minimum, &maximum) == 0);
    CHECK(minimum == UINT64_C(4500000000) && maximum == UINT64_C(6615000000));
    CHECK(birriasdr_set_center_freq(&dev, minimum) == 0);
    CHECK(birriasdr_set_center_freq(&dev, maximum) == 0);
    CHECK(birriasdr_get_tuning_band(&dev, 2, &minimum, &maximum) == BIRRIASDR_ERROR_INVALID);
    CHECK(birriasdr_get_tuning_band(&dev, 0, &minimum, &maximum) == 0);
    CHECK(birriasdr_get_capabilities(&dev) & BIRRIASDR_CAP_TUNING);
    CHECK(minimum == UINT64_C(2156000000) && maximum == UINT64_C(2610000000));
    CHECK(birriasdr_set_center_freq(&dev, minimum) == 0);
    CHECK(birriasdr_set_center_freq(&dev, maximum) == 0);
    CHECK(birriasdr_set_center_freq(&dev, minimum - 1) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_center_freq(&dev, maximum + 1) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_get_center_freq(&dev) == maximum);
    CHECK(birriasdr_set_center_freq(&dev, UINT64_C(2437123456)) == 0);
    CHECK(birriasdr_get_center_freq(&dev) == UINT64_C(2437123456));
    id = bs_lookup_id(0x0e8d, 0x7961);
    CHECK(id && id->qualified && id->min_frequency == UINT64_C(2190000000) && !id->max_frequency);
    dev.min_frequency = id->min_frequency;
    CHECK(birriasdr_get_tuning_band(&dev, 0, &minimum, &maximum) == 0);
    CHECK(minimum == UINT64_C(2190000000) && maximum == UINT64_C(2610000000));
    CHECK(birriasdr_get_tuning_band(&dev, 1, &minimum, &maximum) == 0);
    CHECK(minimum == UINT64_C(4500000000) && maximum == UINT64_C(6615000000));
    dev.max_frequency = UINT64_C(2610000000);
    CHECK(birriasdr_get_tuning_band(&dev, 1, &minimum, &maximum) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_center_freq(&dev, UINT64_C(5180000000)) == BIRRIASDR_ERROR_UNSUPPORTED);
    dev.max_frequency = 0;
    CHECK(birriasdr_get_tuning_range(&dev, &minimum, &maximum) == 0);
    CHECK(minimum == UINT64_C(2190000000) && maximum == UINT64_C(6615000000));
    CHECK(birriasdr_set_center_freq(&dev, minimum - 1) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_get_center_freq(&dev) == UINT64_C(2437123456));
    CHECK(birriasdr_set_center_freq(&dev, minimum) == 0);
    dev.min_frequency = 0;
    CHECK(birriasdr_get_tuning_range(&dev, &minimum, &maximum) == 0);
    CHECK(minimum == UINT64_C(2156000000));
    CHECK(birriasdr_set_sample_rate(&dev, 0) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_sample_rate(&dev, 5000000) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_sample_rate(&dev, 10000000) == 0);
    CHECK(birriasdr_set_sample_rate(&dev, 60000000) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(birriasdr_set_sample_rate(&dev, 20000000) == 0);
    CHECK(birriasdr_get_sample_rate(&dev) == 20000000);
    CHECK(birriasdr_set_sample_rate(&dev, 80000000) == 0);
    CHECK(birriasdr_get_sample_rate(&dev) == 80000000);
    CHECK(birriasdr_set_sample_rate(&dev, 40000000) == 0);
    CHECK(birriasdr_get_sample_rate(&dev) == 40000000);
    CHECK(birriasdr_set_gain_codes(&dev, &gain) == BIRRIASDR_ERROR_STATE);
    CHECK(birriasdr_set_tuner_gain_mode(&dev, 1) == 0);
    CHECK(birriasdr_set_gain_codes(&dev, &gain) == 0);
    gain.lna = 5;
    CHECK(birriasdr_set_gain_codes(&dev, &gain) == 0);
    gain.lna = 6;
    CHECK(birriasdr_set_gain_codes(&dev, &gain) == BIRRIASDR_ERROR_INVALID);
    gain.lna = 9;
    CHECK(birriasdr_set_gain_codes(&dev, &gain) == BIRRIASDR_ERROR_INVALID);
    CHECK(birriasdr_cancel_async(&dev) == BIRRIASDR_ERROR_STATE);
    CHECK(atomic_load(&dev.run_state) == BS_IDLE);
    atomic_store(&dev.run_state, BS_RUNNING);
    CHECK(birriasdr_cancel_async(&dev) == 0);
    CHECK(atomic_load(&dev.run_state) == BS_CANCELLING);
    CHECK(birriasdr_cancel_async(&dev) == 0);
    CHECK(birriasdr_set_tuner_gain_mode(&dev, 0) == BIRRIASDR_ERROR_BUSY);
    CHECK(birriasdr_set_center_freq(&dev, minimum) == BIRRIASDR_ERROR_BUSY);
    CHECK(birriasdr_close(&dev) == BIRRIASDR_ERROR_BUSY);
    CHECK(pthread_mutex_destroy(&dev.control_mutex) == 0);
}

struct burst_obs {
    unsigned hdr_count;
    unsigned hb_count;
    unsigned payload_count;
    struct birriasdr_burst_meta meta;
    uint16_t meta_packets;
    struct birriasdr_heartbeat hb;
};

static int observe_burst_hdr(void *context, const struct birriasdr_burst_meta *meta, uint16_t packets)
{
    struct burst_obs *o = context;
    ++o->hdr_count;
    o->meta = *meta;
    o->meta_packets = packets;
    return 0;
}

static int observe_hb(void *context, const struct birriasdr_heartbeat *hb)
{
    struct burst_obs *o = context;
    ++o->hb_count;
    o->hb = *hb;
    return 0;
}

static void dummy_async_cb(const int16_t *iq, uint32_t count, uint64_t first, void *context)
{
    (void)iq; (void)count; (void)first; (void)context;
}

static int observe_dense_payload(void *context, const uint8_t *raw)
{
    struct burst_obs *o = context;
    int16_t iq[BS_PACKET_SAMPLES * 2];
    CHECK(bs_decode_iq(raw, iq, BS_PACKET_SAMPLES) == 0);
    ++o->payload_count;
    return 0;
}

static void make_hb_frame(uint8_t hb[48], uint32_t seq, uint32_t nonce)
{
    memset(hb, 0, 48);
    bs_put_le32(hb, 0x3800002c);
    bs_put_le32(hb + 4, 7);
    bs_put_le32(hb + 8, 12345);
    bs_put_le32(hb + 12, 260000);
    bs_put_le32(hb + 16, (3u << 16) | 12u);
    bs_put_le32(hb + 20, 4650);
    bs_put_le32(hb + 24, 0x38000014);
    hb[28] = 0xed;
    hb[32] = 0xf8;
    bs_put_le32(hb + 36, seq);
    bs_put_le32(hb + 40, nonce);
}

static void make_cp_frame(uint8_t cp[48], uint32_t seq, uint32_t nonce,
                          uint32_t cp_rejected, uint32_t last_cp_us, uint32_t max_cp_us)
{
    memset(cp, 0, 48);
    bs_put_le32(cp, 0x3800002c);
    bs_put_le32(cp + 4, cp_rejected);
    bs_put_le32(cp + 8, last_cp_us);
    bs_put_le32(cp + 12, max_cp_us);
    bs_put_le32(cp + 24, 0x38000014);
    cp[28] = 0xed;
    cp[32] = 0xf9;
    bs_put_le32(cp + 36, seq);
    bs_put_le32(cp + 40, nonce);
}

static void make_burst_frame(uint8_t bh[48], uint32_t seq, uint32_t nonce, uint16_t flags, uint16_t pkts)
{
    memset(bh, 0, 48);
    bs_put_le32(bh, 0x3800002c);
    bs_put_le32(bh + 4, 8);
    bs_put_le32(bh + 8, 999111);
    bs_put_le32(bh + 12, 345000);
    bs_put_le32(bh + 16, 260000);
    bs_put_le32(bh + 20, ((uint32_t)flags << 16) | pkts);
    bs_put_le32(bh + 24, 0x38000014);
    bh[28] = 0xed;
    bh[32] = 0xf7;
    bs_put_le32(bh + 36, seq);
    bs_put_le32(bh + 40, nonce);
}

static void test_burst_framing(void)
{
    uint8_t stream[48 + 48 + BS_FRAME_BYTES * 2];
    uint8_t hb[48], bh[48], df[BS_FRAME_BYTES];
    make_hb_frame(hb, 0, 0xabcdef01u);
    make_burst_frame(bh, 0, 0xabcdef01u, 1, 2);
    memcpy(stream, hb, 48);
    memcpy(stream + 48, bh, 48);
    make_frame(df, 0);
    bs_put_le32(df + 40, 0xabcdef01u);
    memcpy(stream + 96, df, sizeof(df));
    make_frame(df, 1);
    bs_put_le32(df + 40, 0xabcdef01u);
    memcpy(stream + 96 + sizeof(df), df, sizeof(df));

    for (size_t split = 0; split <= sizeof(stream); split += 17) {
        struct burst_obs o = {0};
        struct bs_framer f = {
            .nonce = 0xabcdef01u,
            .payload = observe_dense_payload,
            .burst = observe_burst_hdr,
            .heartbeat = observe_hb,
            .context = &o,
        };
        CHECK(bs_framer_feed(&f, stream, split) == 0);
        CHECK(bs_framer_feed(&f, stream + split, sizeof(stream) - split) == 0);
        CHECK(bs_framer_finish(&f, 2) == 0);
        CHECK(o.hb_count == 1 && o.hb.bursts_sent == 7 && o.hb.chunks_scanned == 12345);
        CHECK(o.hb.noise_floor == 260000 && o.hb.max_scan_us == 12 && o.hb.gate_overruns == 3);
        CHECK(o.hb.last_drain_us == 4650);
        CHECK(o.hdr_count == 1 && o.meta.burst_id == 8 && o.meta.trigger_us == 999111);
        CHECK(o.meta.win_energy == 345000 && o.meta.noise_floor == 260000);
        CHECK(o.meta.flags == 1 && o.meta_packets == 2 && o.payload_count == 2);
    }

    /* Byte-wise split across 0xf7 and 0xf8 headers */
    for (size_t split = 0; split <= 48; ++split) {
        struct burst_obs o = {0};
        struct bs_framer f = {
            .nonce = 0xabcdef01u,
            .payload = observe_dense_payload,
            .burst = observe_burst_hdr,
            .heartbeat = observe_hb,
            .context = &o,
        };
        CHECK(bs_framer_feed(&f, hb, split) == 0);
        CHECK(bs_framer_feed(&f, hb + split, 48 - split) == 0);
        CHECK(o.hb_count == 1 && o.hdr_count == 0);
        CHECK(bs_framer_feed(&f, bh, split) == 0);
        CHECK(bs_framer_feed(&f, bh + split, 48 - split) == 0);
        CHECK(o.hdr_count == 1);
    }

    /* Missing callbacks and corrupt fields must fail immediately */
    struct burst_obs o = {0};
    struct bs_framer no_cb = {.nonce = 0xabcdef01u, .payload = observe_dense_payload, .context = &o};
    CHECK(bs_framer_feed(&no_cb, bh, sizeof(bh)) == BIRRIASDR_ERROR_PROTOCOL);
    no_cb = (struct bs_framer){.nonce = 0xabcdef01u, .payload = observe_dense_payload, .context = &o};
    CHECK(bs_framer_feed(&no_cb, hb, sizeof(hb)) == BIRRIASDR_ERROR_PROTOCOL);

    struct bs_framer bad_pkts = {.nonce = 0xabcdef01u, .burst = observe_burst_hdr, .context = &o};
    make_burst_frame(bh, 0, 0xabcdef01u, 1, 0);
    CHECK(bs_framer_feed(&bad_pkts, bh, sizeof(bh)) == BIRRIASDR_ERROR_PROTOCOL);
    bad_pkts = (struct bs_framer){.nonce = 0xabcdef01u, .burst = observe_burst_hdr, .context = &o};
    make_burst_frame(bh, 0, 0xabcdef01u, 1, 33);
    CHECK(bs_framer_feed(&bad_pkts, bh, sizeof(bh)) == BIRRIASDR_ERROR_PROTOCOL);
    bad_pkts = (struct bs_framer){.nonce = 0xabcdef01u, .burst = observe_burst_hdr, .context = &o};
    make_burst_frame(bh, 0, 0xabcdef01u, 1, 2);
    bh[24] ^= 1;
    CHECK(bs_framer_feed(&bad_pkts, bh, sizeof(bh)) == BIRRIASDR_ERROR_PROTOCOL);

    /* 0xf9 CP telemetry + 0xf8 heartbeat + 0xf7 Mode 3 cs8 flags */
    {
        uint8_t cp[48], stream3[48 + 48 + 48];
        uint16_t m3_flags = (uint16_t)((77u << 8) | (3u << 2) | 2u);
        make_cp_frame(cp, 0, 0xabcdef01u, 11, 610, 740);
        make_burst_frame(bh, 0, 0xabcdef01u, m3_flags, 7);
        memcpy(stream3, cp, 48);
        memcpy(stream3 + 48, hb, 48);
        memcpy(stream3 + 96, bh, 48);
        for (size_t split = 0; split <= sizeof(stream3); split += 7) {
            struct burst_obs obs3 = {0};
            struct bs_framer f3 = {
                .nonce = 0xabcdef01u,
                .payload = observe_dense_payload,
                .burst = observe_burst_hdr,
                .heartbeat = observe_hb,
                .context = &obs3,
            };
            CHECK(bs_framer_feed(&f3, stream3, split) == 0);
            CHECK(bs_framer_feed(&f3, stream3 + split, sizeof(stream3) - split) == 0);
            CHECK(obs3.hb_count == 1 && obs3.hb.cp_rejected == 11);
            CHECK(obs3.hb.last_cp_us == 610 && obs3.hb.max_cp_us == 740);
            CHECK(obs3.hdr_count == 1 && obs3.meta.flags == m3_flags);
            CHECK(obs3.meta.cp_score_q8 == 77 && obs3.meta.cs8_shift == 3);
        }
        struct burst_obs obs3 = {0};
        struct bs_framer no_hb_for_cp = {.nonce = 0xabcdef01u, .burst = observe_burst_hdr, .context = &obs3};
        CHECK(bs_framer_feed(&no_hb_for_cp, cp, sizeof(cp)) == BIRRIASDR_ERROR_PROTOCOL);

        struct bs_framer bad_shift = {.nonce = 0xabcdef01u, .burst = observe_burst_hdr, .context = &obs3};
        make_burst_frame(bh, 0, 0xabcdef01u, (uint16_t)((7u << 2) | 2u), 7);
        CHECK(bs_framer_feed(&bad_shift, bh, sizeof(bh)) == BIRRIASDR_ERROR_PROTOCOL);
        bad_shift = (struct bs_framer){.nonce = 0xabcdef01u, .burst = observe_burst_hdr, .context = &obs3};
        make_burst_frame(bh, 0, 0xabcdef01u, 3u, 7);
        CHECK(bs_framer_feed(&bad_shift, bh, sizeof(bh)) == BIRRIASDR_ERROR_PROTOCOL);
    }

    /* Validate birriasdr_set_gate bounds cleanly */
    birriasdr_dev_t dev = {0};
    atomic_init(&dev.run_state, BS_IDLE);
    CHECK(pthread_mutex_init(&dev.control_mutex, NULL) == 0);
    struct birriasdr_gate_config cfg = {.mode = 1};
    CHECK(birriasdr_set_gate(&dev, &cfg, NULL, NULL, NULL) == BIRRIASDR_ERROR_INVALID);
    void *dummy = &o;
    birriasdr_burst_cb_t bcb = (birriasdr_burst_cb_t)(uintptr_t)&observe_burst_hdr;
    cfg.thresh_q4 = 16;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == BIRRIASDR_ERROR_INVALID);
    cfg.thresh_q4 = 20;
    cfg.burst_chunks = 31;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == BIRRIASDR_ERROR_INVALID);
    cfg.mode = 2;
    cfg.burst_chunks = 29;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == BIRRIASDR_ERROR_INVALID);
    cfg.burst_chunks = 30;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == 0);
    CHECK(dev.gate_enabled && dev.gate_config.mode == 2);
    cfg.mode = 3;
    cfg.burst_chunks = 30;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == BIRRIASDR_ERROR_INVALID);
    cfg.burst_chunks = 2;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == BIRRIASDR_ERROR_INVALID);
    cfg.burst_chunks = 10;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == BIRRIASDR_ERROR_INVALID);
    cfg.burst_chunks = 28;
    cfg.cp_thresh_q8 = 256;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == BIRRIASDR_ERROR_INVALID);
    cfg.cp_thresh_q8 = 48;
    cfg.burst_chunks = 24;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == BIRRIASDR_ERROR_INVALID);
    cfg.burst_chunks = 28;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == 0);
    CHECK(dev.gate_enabled && dev.gate_config.mode == 3 && dev.gate_config.cp_thresh_q8 == 48);
    cfg.burst_chunks = 0;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == 0);
    cfg.mode = 4;
    CHECK(birriasdr_set_gate(&dev, &cfg, bcb, NULL, dummy) == BIRRIASDR_ERROR_INVALID);
    CHECK(birriasdr_set_gate(&dev, NULL, NULL, NULL, NULL) == 0);
    CHECK(!dev.gate_enabled);
    dev.usb_highspeed_only = true;
    CHECK(bs_stream(&dev, dummy_async_cb, NULL, 0, 16384, 0) == BIRRIASDR_ERROR_UNSUPPORTED);
    CHECK(pthread_mutex_destroy(&dev.control_mutex) == 0);
}

/* Tests deliberately run without a dongle, root privileges or vendor firmware. */
int main(void)
{
    test_framing();
    test_gap_events();
    test_samples();
    test_halved_samples();
    test_cs8_samples();
    test_events();
    test_all_sample_values();
    test_image();
    test_burst_framing();
    test_api();
    puts("core tests passed");
    return 0;
}
