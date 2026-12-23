/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Luigi C.
 */
#include "internal.h"
#include <android/log.h>
#include <inttypes.h>
#include <jni.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define LOG_TAG "BirriaSDR"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

static _Thread_local char g_last_err[256];

static void set_last_error(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_last_err, sizeof(g_last_err), fmt, ap);
    va_end(ap);
}

struct jni_gate_ctx {
    JNIEnv *env;
    birriasdr_dev_t *dev;
    jobject cb;
    jmethodID on_burst_mid;
    jmethodID on_hb_mid;
};

static void on_burst(const int16_t *iq, const struct birriasdr_burst_meta *meta, void *context)
{
    struct jni_gate_ctx *ctx = context;
    if (!iq || !meta || !ctx || !ctx->env || !ctx->cb || !ctx->on_burst_mid)
        return;
    JNIEnv *env = ctx->env;
    if ((*env)->ExceptionCheck(env)) {
        birriasdr_cancel_async(ctx->dev);
        return;
    }
    if (meta->samples > (uint32_t)(INT32_MAX / 4)) {
        set_last_error("burst sample count overflow: %" PRIu32, meta->samples);
        birriasdr_cancel_async(ctx->dev);
        return;
    }
    jsize nbytes = (jsize)(meta->samples * 4u);
    jbyteArray arr = (*env)->NewByteArray(env, nbytes);
    if (!arr) {
        LOGW("NewByteArray(%d) failed", (int)nbytes);
        birriasdr_cancel_async(ctx->dev);
        return;
    }
    if (nbytes > 0)
        (*env)->SetByteArrayRegion(env, arr, 0, nbytes, (const jbyte *)iq);
    (*env)->CallVoidMethod(env, ctx->cb, ctx->on_burst_mid, arr,
                           (jint)meta->samples,
                           (jint)meta->burst_id,
                           (jlong)(uint64_t)meta->trigger_us,
                           (jlong)(uint64_t)meta->win_energy,
                           (jlong)(uint64_t)meta->noise_floor,
                           (jint)(uint32_t)meta->flags,
                           (jint)(uint32_t)meta->cp_score_q8,
                           (jint)(uint32_t)meta->cs8_shift);
    (*env)->DeleteLocalRef(env, arr);
    if ((*env)->ExceptionCheck(env)) {
        LOGW("Java exception in onBurst callback; cancelling stream");
        birriasdr_cancel_async(ctx->dev);
    }
}

static void on_heartbeat(const struct birriasdr_heartbeat *hb, void *context)
{
    struct jni_gate_ctx *ctx = context;
    if (!hb || !ctx || !ctx->env || !ctx->cb || !ctx->on_hb_mid)
        return;
    JNIEnv *env = ctx->env;
    if ((*env)->ExceptionCheck(env)) {
        birriasdr_cancel_async(ctx->dev);
        return;
    }
    (*env)->CallVoidMethod(env, ctx->cb, ctx->on_hb_mid,
                           (jlong)(uint64_t)hb->bursts_sent,
                           (jlong)(uint64_t)hb->chunks_scanned,
                           (jlong)(uint64_t)hb->noise_floor,
                           (jint)(uint32_t)hb->max_scan_us,
                           (jint)(uint32_t)hb->gate_overruns,
                           (jlong)(uint64_t)hb->last_drain_us,
                           (jlong)(uint64_t)hb->cp_rejected,
                           (jlong)(uint64_t)hb->last_cp_us,
                           (jlong)(uint64_t)hb->max_cp_us);
    if ((*env)->ExceptionCheck(env)) {
        LOGW("Java exception in onHeartbeat callback; cancelling stream");
        birriasdr_cancel_async(ctx->dev);
    }
}

JNIEXPORT jlong JNICALL
Java_dev_local_v2xcapture_Mt7921Native_nativeOpen(JNIEnv *env, jclass cls,
                                                   jint fd, jint vid, jint pid,
                                                   jint iface, jint ep_in,
                                                   jint ep_cmd, jint ep_dl,
                                                   jboolean highspeed_only)
{
    (void)env;
    (void)cls;
    g_last_err[0] = '\0';
    if (fd < 0 || iface < 0 ||
        vid < 0 || vid > 0xffff || pid < 0 || pid > 0xffff ||
        ep_in < 0 || ep_in > 0xff || ep_cmd < 0 || ep_cmd > 0xff ||
        ep_dl < 0 || ep_dl > 0xff) {
        set_last_error("invalid USB descriptor parameters (fd=%d vid=%d pid=%d iface=%d)",
                       (int)fd, (int)vid, (int)pid, (int)iface);
        LOGW("%s", g_last_err);
        return 0;
    }
    birriasdr_dev_t *dev = NULL;
    int rc = bs_usb_open_fd(&dev, (int)fd, (uint16_t)vid, (uint16_t)pid,
                            (int)iface, (uint8_t)ep_in, (uint8_t)ep_cmd,
                            (uint8_t)ep_dl, highspeed_only != JNI_FALSE);
    if (rc < 0) {
        set_last_error("open %04x:%04x failed: %s (%d)",
                       (unsigned)vid, (unsigned)pid, birriasdr_strerror(rc), rc);
        LOGW("%s", g_last_err);
        return 0;
    }
    LOGI("opened %04x:%04x fd=%d iface=%d in=0x%02x cmd=0x%02x dl=0x%02x hs=%d",
         (unsigned)vid, (unsigned)pid, (int)fd, (int)iface,
         (unsigned)ep_in, (unsigned)ep_cmd, (unsigned)ep_dl,
         highspeed_only != JNI_FALSE ? 1 : 0);
    return (jlong)(uintptr_t)dev;
}

JNIEXPORT jstring JNICALL
Java_dev_local_v2xcapture_Mt7921Native_nativeLastError(JNIEnv *env, jclass cls)
{
    (void)cls;
    return (*env)->NewStringUTF(env, g_last_err);
}

JNIEXPORT jint JNICALL
Java_dev_local_v2xcapture_Mt7921Native_nativeStreamGated(JNIEnv *env, jclass cls,
                                                          jlong handle, jlong freq_hz,
                                                          jint rate, jint lna,
                                                          jint lpf, jint dig,
                                                          jint gate_mode, jint thresh_q4,
                                                          jint cp_thresh_q8, jobject cb)
{
    (void)cls;
    g_last_err[0] = '\0';
    if (!handle || !cb || freq_hz <= 0 || rate <= 0 ||
        lna < 0 || lna > 255 || lpf < 0 || lpf > 255 || dig < 0 || dig > 255 ||
        gate_mode < 1 || gate_mode > 3 || thresh_q4 < 0 || cp_thresh_q8 < 0) {
        set_last_error("invalid stream arguments");
        LOGW("%s", g_last_err);
        return BIRRIASDR_ERROR_INVALID;
    }

    birriasdr_dev_t *dev = (birriasdr_dev_t *)(uintptr_t)handle;
    jclass cb_cls = (*env)->GetObjectClass(env, cb);
    if (!cb_cls) {
        set_last_error("GetObjectClass failed");
        LOGW("%s", g_last_err);
        return BIRRIASDR_ERROR_INVALID;
    }
    jmethodID on_burst_mid = (*env)->GetMethodID(env, cb_cls, "onBurst", "([BIIJJJIII)V");
    jmethodID on_hb_mid = (*env)->GetMethodID(env, cb_cls, "onHeartbeat", "(JJJIIJJJJ)V");
    (*env)->DeleteLocalRef(env, cb_cls);
    if (!on_burst_mid || !on_hb_mid || (*env)->ExceptionCheck(env)) {
        set_last_error("missing Mt7921Native.Callback methods");
        LOGW("%s", g_last_err);
        return BIRRIASDR_ERROR_INVALID;
    }

    int rc = birriasdr_set_sample_rate(dev, (uint32_t)rate);
    if (rc < 0) {
        set_last_error("set_sample_rate(%d) failed: %s (%d)",
                       (int)rate, birriasdr_strerror(rc), rc);
        LOGW("%s", g_last_err);
        return rc;
    }
    rc = birriasdr_set_center_freq(dev, (uint64_t)freq_hz);
    if (rc < 0) {
        set_last_error("set_center_freq(%" PRId64 ") failed: %s (%d)",
                       (int64_t)freq_hz, birriasdr_strerror(rc), rc);
        LOGW("%s", g_last_err);
        return rc;
    }
    rc = birriasdr_set_tuner_gain_mode(dev, 1);
    if (rc < 0) {
        set_last_error("set_tuner_gain_mode(1) failed: %s (%d)",
                       birriasdr_strerror(rc), rc);
        LOGW("%s", g_last_err);
        return rc;
    }
    struct birriasdr_gain gain = {
        .lna = (uint8_t)lna,
        .lpf = (uint8_t)lpf,
        .digital = (uint8_t)dig,
    };
    rc = birriasdr_set_gain_codes(dev, &gain);
    if (rc < 0) {
        set_last_error("set_gain_codes(%d,%d,%d) failed: %s (%d)",
                       (int)lna, (int)lpf, (int)dig, birriasdr_strerror(rc), rc);
        LOGW("%s", g_last_err);
        return rc;
    }

    struct jni_gate_ctx ctx = {
        .env = env,
        .dev = dev,
        .cb = cb,
        .on_burst_mid = on_burst_mid,
        .on_hb_mid = on_hb_mid,
    };
    struct birriasdr_gate_config cfg = {
        .mode = (uint32_t)gate_mode,
        .thresh_q4 = (uint32_t)thresh_q4,
        .post_chunks = 0,
        .burst_chunks = 0,
        .scan_shift = 0,
        .min_floor = 0,
        .cp_thresh_q8 = (uint32_t)cp_thresh_q8,
    };
    rc = birriasdr_set_gate(dev, &cfg, on_burst, on_heartbeat, &ctx);
    if (rc < 0) {
        set_last_error("set_gate failed: %s (%d)", birriasdr_strerror(rc), rc);
        LOGW("%s", g_last_err);
        return rc;
    }

    LOGI("starting gated stream freq=%" PRId64 " rate=%d gain=%d,%d,%d mode=%d q4=%d cp=%d",
         (int64_t)freq_hz, (int)rate, (int)lna, (int)lpf, (int)dig,
         (int)gate_mode, (int)thresh_q4, (int)cp_thresh_q8);
    rc = birriasdr_read_async(dev, NULL, NULL, 16, 16384);
    birriasdr_set_gate(dev, NULL, NULL, NULL, NULL);
    if (rc < 0) {
        struct birriasdr_stream_stats st;
        memset(&st, 0, sizeof(st));
        birriasdr_get_stream_stats(dev, &st);
        set_last_error("read_async ended: %s (%d, stage=%u, fw=%u)",
                       birriasdr_strerror(rc), rc, (unsigned)st.stage,
                       (unsigned)st.firmware_state);
        LOGW("%s", g_last_err);
    } else {
        LOGI("read_async completed cleanly");
    }
    return rc;
}

JNIEXPORT void JNICALL
Java_dev_local_v2xcapture_Mt7921Native_nativeRequestUsbReset(JNIEnv *env, jclass cls, jlong handle)
{
    (void)env;
    (void)cls;
    if (!handle)
        return;
    birriasdr_dev_t *dev = (birriasdr_dev_t *)(uintptr_t)handle;
    dev->needs_usb_reset = true;
}

JNIEXPORT void JNICALL
Java_dev_local_v2xcapture_Mt7921Native_nativeCancel(JNIEnv *env, jclass cls, jlong handle)
{
    (void)env;
    (void)cls;
    if (!handle)
        return;
    birriasdr_dev_t *dev = (birriasdr_dev_t *)(uintptr_t)handle;
    birriasdr_cancel_async(dev);
}

JNIEXPORT jstring JNICALL
Java_dev_local_v2xcapture_Mt7921Native_nativeClose(JNIEnv *env, jclass cls, jlong handle)
{
    (void)cls;
    if (!handle)
        return (*env)->NewStringUTF(env, "");
    birriasdr_dev_t *dev = (birriasdr_dev_t *)(uintptr_t)handle;
    struct birriasdr_stream_stats stats;
    memset(&stats, 0, sizeof(stats));
    int stats_rc = birriasdr_get_stream_stats(dev, &stats);
    int close_rc = birriasdr_close(dev);
    int reset_val = stats.reset_error ? stats.reset_error : close_rc;
    char buf[256];
    snprintf(buf, sizeof(buf),
             "samples=%" PRIu64 " packets=%" PRIu64 " usb_bytes=%" PRIu64
             " fw_state=%" PRIu32 " dma_err=%" PRIu32 " reset=%d",
             stats.samples, stats.packets, stats.usb_bytes,
             stats.firmware_state, stats.dma_errors, reset_val);
    LOGI("close: %s (stats_rc=%d close_rc=%d)", buf, stats_rc, close_rc);
    return (*env)->NewStringUTF(env, buf);
}

JNIEXPORT jstring JNICALL
Java_dev_local_v2xcapture_Mt7921Native_nativeErrorString(JNIEnv *env, jclass cls, jint err)
{
    (void)cls;
    return (*env)->NewStringUTF(env, birriasdr_strerror((int)err));
}
