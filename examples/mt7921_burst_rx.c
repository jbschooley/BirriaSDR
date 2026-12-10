/* SPDX-License-Identifier: MIT
 * On-chip gated MT7921/MT7961 burst capture utility built on libbirriasdr.
 */
#include "birriasdr.h"
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static volatile sig_atomic_t interrupted;

static void on_signal(int signal_number)
{
    (void)signal_number;
    interrupted = 1;
}

struct arguments {
    uint64_t frequency;
    uint32_t rate;
    bool manual_gain;
    struct birriasdr_gain gain;
    struct birriasdr_gate_config gate;
    double seconds;
    const char *out_prefix;
};

struct capture_state {
    birriasdr_dev_t *dev;
    uint32_t rate;
    uint32_t pad_samples;
    FILE *cs16;
    FILE *csv;
    uint64_t bursts_delivered;
    uint64_t samples_delivered;
    uint64_t cursor_samples;
    int io_error;
    struct birriasdr_heartbeat last_hb;
    bool have_hb;
    atomic_bool done;
    double seconds;
};

static int parse_u64(const char *text, uint64_t *value, bool allow_zero)
{
    char *end;
    unsigned long long number;
    if (!text || *text < '0' || *text > '9')
        return -1;
    errno = 0;
    number = strtoull(text, &end, 10);
    if (errno || *end || (!allow_zero && number == 0) || number > UINT64_MAX)
        return -1;
    *value = (uint64_t)number;
    return 0;
}

static int parse_f64(const char *text, double *value)
{
    char *end;
    double v;
    if (!text || !*text)
        return -1;
    errno = 0;
    v = strtod(text, &end);
    if (errno || *end || v <= 0.0)
        return -1;
    *value = v;
    return 0;
}

static int parse_gain(const char *text, bool *manual, struct birriasdr_gain *gain)
{
    if (!strcmp(text, "default")) {
        *manual = false;
        return 0;
    }
    char *end = NULL;
    unsigned long vals[3];
    const char *p = text;
    for (int i = 0; i < 3; ++i) {
        if (*p < '0' || *p > '9')
            return -1;
        errno = 0;
        vals[i] = strtoul(p, &end, 10);
        if (errno)
            return -1;
        if (i < 2) {
            if (*end != ',')
                return -1;
            p = end + 1;
        } else {
            if (*end != '\0')
                return -1;
        }
    }
    if (vals[0] > 5 || vals[1] > 8 || vals[2] > 12)
        return -1;
    *manual = true;
    gain->lna = (uint8_t)vals[0];
    gain->lpf = (uint8_t)vals[1];
    gain->digital = (uint8_t)vals[2];
    return 0;
}

static int parse_arguments(int argc, char **argv, struct arguments *args)
{
    int i = 1;
    memset(args, 0, sizeof(*args));
    args->frequency = 5915000000ULL;
    args->rate = 40000000u;
    args->gate.mode = 1u;

    while (i < argc) {
        const char *flag = argv[i];
        if (strncmp(flag, "--", 2) || i + 1 >= argc)
            return -1;
        const char *val = argv[i + 1];
        if (!strcmp(flag, "--frequency")) {
            if (parse_u64(val, &args->frequency, false))
                return -1;
        } else if (!strcmp(flag, "--rate")) {
            uint64_t r;
            if (parse_u64(val, &r, false) || r > UINT32_MAX)
                return -1;
            args->rate = (uint32_t)r;
        } else if (!strcmp(flag, "--gain")) {
            if (parse_gain(val, &args->manual_gain, &args->gain))
                return -1;
        } else if (!strcmp(flag, "--gate-mode")) {
            uint64_t m;
            if (parse_u64(val, &m, false) || (m != 1 && m != 2 && m != 3))
                return -1;
            args->gate.mode = (uint32_t)m;
        } else if (!strcmp(flag, "--cp-thresh")) {
            uint64_t q;
            if (parse_u64(val, &q, true) || q > 255)
                return -1;
            args->gate.cp_thresh_q8 = (uint32_t)q;
        } else if (!strcmp(flag, "--thresh")) {
            uint64_t q;
            if (parse_u64(val, &q, true) || q > 64)
                return -1;
            args->gate.thresh_q4 = (uint32_t)q;
        } else if (!strcmp(flag, "--post")) {
            uint64_t p;
            if (parse_u64(val, &p, true) || p > 24)
                return -1;
            args->gate.post_chunks = (uint32_t)p;
        } else if (!strcmp(flag, "--chunks")) {
            uint64_t c;
            if (parse_u64(val, &c, true) || c > 30)
                return -1;
            args->gate.burst_chunks = (uint32_t)c;
        } else if (!strcmp(flag, "--scan-shift")) {
            uint64_t s;
            if (parse_u64(val, &s, true) || s > 2)
                return -1;
            args->gate.scan_shift = (uint32_t)s;
        } else if (!strcmp(flag, "--min-floor")) {
            uint64_t mf;
            if (parse_u64(val, &mf, true) || mf > UINT32_MAX)
                return -1;
            args->gate.min_floor = (uint32_t)mf;
        } else if (!strcmp(flag, "--seconds")) {
            if (parse_f64(val, &args->seconds))
                return -1;
        } else if (!strcmp(flag, "--out")) {
            args->out_prefix = val;
        } else {
            return -1;
        }
        i += 2;
    }
    return 0;
}

static void on_burst(const int16_t *iq, const struct birriasdr_burst_meta *meta, void *context)
{
    struct capture_state *st = context;
    ++st->bursts_delivered;
    st->samples_delivered += meta->samples;
    if (!st->have_hb)
        st->last_hb.noise_floor = meta->noise_floor;

    if (st->cs16 && st->csv && !st->io_error) {
        uint32_t keep = meta->samples < st->pad_samples ? meta->samples : st->pad_samples;
        uint8_t buf[65536];
        for (uint32_t done = 0; done < keep;) {
            uint32_t n = keep - done;
            if (n > sizeof(buf) / 4u)
                n = sizeof(buf) / 4u;
            for (uint32_t k = 0; k < n * 2u; ++k) {
                uint16_t v = (uint16_t)iq[(size_t)done * 2u + k];
                buf[2u * k] = (uint8_t)v;
                buf[2u * k + 1u] = (uint8_t)(v >> 8);
            }
            if (fwrite(buf, 4, n, st->cs16) != n) {
                st->io_error = 1;
                break;
            }
            done += n;
        }
        memset(buf, 0, sizeof(buf));
        for (uint32_t rem = st->pad_samples - keep; rem > 0 && !st->io_error;) {
            uint32_t n = rem;
            if (n > sizeof(buf) / 4u)
                n = sizeof(buf) / 4u;
            if (fwrite(buf, 4, n, st->cs16) != n) {
                st->io_error = 1;
                break;
            }
            rem -= n;
        }
        double ratio = meta->noise_floor ? (double)meta->win_energy / (double)meta->noise_floor : 0.0;
        if (!st->io_error &&
            fprintf(st->csv, "%llu,%.4f,%.4f\n",
                    (unsigned long long)st->cursor_samples, ratio, ratio - 1.0) < 0)
            st->io_error = 1;
        st->cursor_samples += st->pad_samples;
    }

    fprintf(stderr, "burst id=%u trig_us=%u W=%u F=%u ratio=%.2f samp=%u flags=%u cp=%u shift=%u\n",
            meta->burst_id, meta->trigger_us, meta->win_energy, meta->noise_floor,
            meta->noise_floor ? (double)meta->win_energy / (double)meta->noise_floor : 0.0,
            meta->samples, meta->flags, meta->cp_score_q8, meta->cs8_shift);

    if (interrupted || st->io_error)
        birriasdr_cancel_async(st->dev);
}

static void on_heartbeat(const struct birriasdr_heartbeat *hb, void *context)
{
    struct capture_state *st = context;
    st->last_hb = *hb;
    st->have_hb = true;
    fprintf(stderr,
            "hb bursts=%u scanned=%u floor=%u max_scan_us=%u last_drain_us=%u overruns=%u "
            "cp_rej=%u last_cp_us=%u max_cp_us=%u\n",
            hb->bursts_sent, hb->chunks_scanned, hb->noise_floor,
            hb->max_scan_us, hb->last_drain_us, hb->gate_overruns,
            hb->cp_rejected, hb->last_cp_us, hb->max_cp_us);
    if (interrupted)
        birriasdr_cancel_async(st->dev);
}

static double monotonic_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void *timer_main(void *context)
{
    struct capture_state *st = context;
    double deadline = st->seconds > 0.0 ? monotonic_sec() + st->seconds : 0.0;
    struct timespec req = {.tv_sec = 0, .tv_nsec = 25000000L};
    while (!atomic_load(&st->done)) {
        if (interrupted || (deadline > 0.0 && monotonic_sec() >= deadline)) {
            birriasdr_cancel_async(st->dev);
            break;
        }
        nanosleep(&req, NULL);
    }
    return NULL;
}

static int list_devices(void)
{
    int count = birriasdr_get_device_count();
    if (count < 0) {
        fprintf(stderr, "%s\n", birriasdr_strerror(count));
        return 1;
    }
    for (int i = 0; i < count; ++i) {
        struct birriasdr_device_info info;
        if (birriasdr_get_device_info((uint32_t)i, &info))
            return 1;
        printf("%d: %04x:%04x %s [%s]\n", i, info.vid, info.pid, info.name,
               info.capabilities & BIRRIASDR_CAP_RX ? "RX implemented" : "unsupported");
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct arguments args;
    birriasdr_dev_t *dev = NULL;
    struct capture_state st = {0};
    struct birriasdr_stream_stats stats = {0};
    pthread_t timer_thr;
    bool timer_started = false;
    int result = 0, close_result = 0;

    if (argc == 2 && !strcmp(argv[1], "--list"))
        return list_devices();
    if (parse_arguments(argc, argv, &args)) {
        fprintf(stderr,
                "Usage: %s --list |\n"
                "       %s [--frequency HZ] [--rate 10000000|20000000|40000000|80000000]\n"
                "          [--gain default|LNA,LPF,DIG] [--gate-mode 1|2|3] [--thresh Q4]\n"
                "          [--post N] [--chunks N] [--scan-shift 0|1|2] [--min-floor N]\n"
                "          [--cp-thresh Q8] [--seconds SEC] [--out PREFIX]\n",
                argv[0], argv[0]);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    st.rate = args.rate;
    st.pad_samples = (args.rate / 1000u) * 8u / 5u;
    st.seconds = args.seconds;
    atomic_init(&st.done, false);

    if (args.out_prefix) {
        size_t plen = strlen(args.out_prefix);
        char *cs16_path = malloc(plen + 16);
        char *csv_path = malloc(plen + 32);
        if (!cs16_path || !csv_path) {
            free(cs16_path);
            free(csv_path);
            return 1;
        }
        snprintf(cs16_path, plen + 16, "%s.cs16", args.out_prefix);
        snprintf(csv_path, plen + 32, "%s.cs16.windows.csv", args.out_prefix);
        st.cs16 = fopen(cs16_path, "wb");
        st.csv = fopen(csv_path, "w");
        free(cs16_path);
        free(csv_path);
        if (!st.cs16 || !st.csv) {
            perror("Failed to open --out files");
            if (st.cs16) fclose(st.cs16);
            if (st.csv) fclose(st.csv);
            return 1;
        }
        fprintf(st.csv, "sample,cp_peak,cp_contrast\n");
    }

    result = birriasdr_open(&dev, 0);
    if (result < 0) {
        fprintf(stderr, "Open: %s\n", birriasdr_strerror(result));
        goto fail_io;
    }
    st.dev = dev;

    if ((result = birriasdr_set_sample_rate(dev, args.rate)) < 0 ||
        (result = birriasdr_set_center_freq(dev, args.frequency)) < 0) {
        fprintf(stderr, "Setup: %s\n", birriasdr_strerror(result));
        goto fail_dev;
    }
    if (args.manual_gain) {
        fprintf(stderr, "gain=manual:%u,%u,%u\n", args.gain.lna, args.gain.lpf, args.gain.digital);
        result = birriasdr_set_tuner_gain_mode(dev, 1);
        if (!result)
            result = birriasdr_set_gain_codes(dev, &args.gain);
    } else {
        fprintf(stderr, "gain=default\n");
    }
    if (result < 0) {
        fprintf(stderr, "Gain: %s\n", birriasdr_strerror(result));
        goto fail_dev;
    }

    result = birriasdr_set_gate(dev, &args.gate, on_burst, on_heartbeat, &st);
    if (result < 0) {
        fprintf(stderr, "Gate: %s\n", birriasdr_strerror(result));
        goto fail_dev;
    }

    if (pthread_create(&timer_thr, NULL, timer_main, &st) == 0)
        timer_started = true;

    double t0 = monotonic_sec();
    result = birriasdr_read_async(dev, NULL, NULL, 0, 16384);
    double wall = monotonic_sec() - t0;

    atomic_store(&st.done, true);
    if (timer_started)
        pthread_join(timer_thr, NULL);

    birriasdr_get_stream_stats(dev, &stats);
    close_result = birriasdr_close(dev);
    dev = NULL;

    if (st.cs16) fclose(st.cs16);
    if (st.csv) fclose(st.csv);

    double usb_mb_s = wall > 0.0 ? (double)stats.usb_bytes / (1e6 * wall) : 0.0;
    fprintf(stderr,
            "summary wall_s=%.2f bursts=%llu cp_rej=%u samples=%llu usb_bytes=%llu usb_mb_s=%.3f "
            "max_scan_us=%u last_cp_us=%u max_cp_us=%u last_drain_us=%u noise_floor=%u overruns=%u "
            "stream=%s firmware_state=%u stage=%d reset=%s dma_errors=%u\n",
            wall,
            (unsigned long long)st.bursts_delivered,
            st.last_hb.cp_rejected,
            (unsigned long long)st.samples_delivered,
            (unsigned long long)stats.usb_bytes,
            usb_mb_s,
            st.last_hb.max_scan_us,
            st.last_hb.last_cp_us,
            st.last_hb.max_cp_us,
            st.last_hb.last_drain_us,
            st.last_hb.noise_floor,
            st.last_hb.gate_overruns,
            birriasdr_strerror(result),
            stats.firmware_state,
            stats.stage,
            birriasdr_strerror(stats.reset_error),
            stats.dma_errors);

    return (result || close_result || st.io_error) ? 1 : 0;

fail_dev:
    birriasdr_close(dev);
fail_io:
    if (st.cs16) fclose(st.cs16);
    if (st.csv) fclose(st.csv);
    return 1;
}
