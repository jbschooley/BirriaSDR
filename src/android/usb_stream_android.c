/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Luigi C.
 */
#include "usb_stream.h"
#include <errno.h>
#include <linux/usbdevice_fs.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>

struct transfer_slot {
    struct bs_reader *reader;
    struct usbdevfs_urb *urb;
    uint8_t *buf;
    bool pending;
    struct transfer_slot *next;
};

struct bs_reader {
    birriasdr_dev_t *dev;
    pthread_mutex_t mutex;
    pthread_cond_t ready;
    pthread_t thread;
    bool started, stopping, backpressure;
    int error;
    unsigned depth, inflight, capacity, head, tail, count;
    struct transfer_slot *slots;
    struct transfer_slot *held_head, *held_tail;
    uint8_t *queue;
    unsigned *lengths;
};

static int ioctl_retry(int fd, unsigned long req, void *arg)
{
    int ret;
    do {
        ret = ioctl(fd, (unsigned int)req, arg);
    } while (ret < 0 && errno == EINTR);
    return ret;
}

static int map_stream_errno(int err)
{
    switch (err) {
    case ENODEV:
    case ESHUTDOWN:
        return BIRRIASDR_ERROR_NO_DEVICE;
    case ENOMEM:
        return BIRRIASDR_ERROR_NO_MEMORY;
    default:
        return BIRRIASDR_ERROR_IO;
    }
}

static void mark_all_unlinked(struct bs_reader *reader)
{
    for (unsigned i = 0; i < reader->depth; ++i)
        reader->slots[i].pending = false;
    reader->inflight = 0;
}

static void cancel_transfers(struct bs_reader *reader)
{
    if (reader->stopping)
        return;
    reader->stopping = true;
    int fd = reader->dev->usb_fd;
    bool lost = fd < 0;
    for (unsigned i = 0; i < reader->depth; ++i) {
        if (!reader->slots[i].pending)
            continue;
        if (!lost && ioctl_retry(fd, USBDEVFS_DISCARDURB, reader->slots[i].urb) < 0) {
            if (errno == ENODEV || errno == ESHUTDOWN || errno == EBADF)
                lost = true;
            /* EINVAL / ENOENT means the URB already completed and awaits reaping. */
        }
    }
    if (lost) {
        mark_all_unlinked(reader);
        if (!reader->error)
            reader->error = BIRRIASDR_ERROR_NO_DEVICE;
    }
}

static void queue_transfer(struct bs_reader *reader, const struct transfer_slot *slot)
{
    size_t length = (size_t)slot->urb->actual_length;
    if (length > BS_USB_BYTES)
        length = BS_USB_BYTES;
    memcpy(reader->queue + (size_t)reader->tail * BS_USB_BYTES, slot->buf, length);
    reader->lengths[reader->tail] = (unsigned)length;
    reader->tail = (reader->tail + 1) % reader->capacity;
    ++reader->count;
}

static void submit_slot(struct transfer_slot *slot)
{
    struct bs_reader *reader = slot->reader;
    int fd = reader->dev->usb_fd;
    if (fd < 0 || reader->dev->usb_lost) {
        reader->error = BIRRIASDR_ERROR_NO_DEVICE;
        return;
    }
    memset(slot->urb, 0, sizeof(*slot->urb));
    slot->urb->type = USBDEVFS_URB_TYPE_BULK;
    slot->urb->endpoint = reader->dev->ep_in;
    slot->urb->buffer = slot->buf;
    slot->urb->buffer_length = BS_USB_BYTES;
    slot->urb->usercontext = slot;
    if (ioctl_retry(fd, USBDEVFS_SUBMITURB, slot->urb) < 0) {
        reader->error = map_stream_errno(errno);
    } else {
        slot->pending = true;
        ++reader->inflight;
    }
}

static void handle_completed_slot(struct bs_reader *reader, struct transfer_slot *slot)
{
    pthread_mutex_lock(&reader->mutex);
    if (slot->pending) {
        slot->pending = false;
        if (reader->inflight > 0)
            --reader->inflight;
    }
    bool held = false;
    if (!reader->stopping && !reader->error) {
        int status = slot->urb->status;
        if (status != 0) {
            reader->error = (status == -ENODEV || status == -ESHUTDOWN) ?
                BIRRIASDR_ERROR_NO_DEVICE : BIRRIASDR_ERROR_IO;
        } else if (slot->urb->actual_length > 0) {
            if (reader->held_head || reader->count == reader->capacity) {
                if (reader->backpressure) {
                    slot->next = NULL;
                    if (reader->held_tail)
                        reader->held_tail->next = slot;
                    else
                        reader->held_head = slot;
                    reader->held_tail = slot;
                    held = true;
                } else {
                    reader->error = BIRRIASDR_ERROR_OVERRUN;
                }
            } else {
                queue_transfer(reader, slot);
            }
        }
        if (!reader->error && !held)
            submit_slot(slot);
    }
    pthread_cond_broadcast(&reader->ready);
    pthread_mutex_unlock(&reader->mutex);
}

static void resume_transfers(struct bs_reader *reader)
{
    while (!reader->stopping && !reader->error && reader->held_head &&
           reader->count < reader->capacity) {
        struct transfer_slot *slot = reader->held_head;
        reader->held_head = slot->next;
        if (!reader->held_head)
            reader->held_tail = NULL;
        slot->next = NULL;
        queue_transfer(reader, slot);
        submit_slot(slot);
    }
}

static void drain_ready_urbs(struct bs_reader *reader, int fd, int *reap_err)
{
    void *reaped_ptr = NULL;
    *reap_err = EAGAIN;
    while (ioctl_retry(fd, USBDEVFS_REAPURBNDELAY, &reaped_ptr) == 0) {
        struct usbdevfs_urb *urb = reaped_ptr;
        struct transfer_slot *slot = urb->usercontext;
        handle_completed_slot(reader, slot);
        reaped_ptr = NULL;
    }
    *reap_err = errno;
}

static void *pump_events(void *context)
{
    struct bs_reader *reader = context;
    for (;;) {
        pthread_mutex_lock(&reader->mutex);
        resume_transfers(reader);
        if (reader->error)
            cancel_transfers(reader);
        bool done = reader->stopping && reader->inflight == 0;
        pthread_mutex_unlock(&reader->mutex);
        if (done)
            return NULL;

        int fd = reader->dev->usb_fd;
        if (fd < 0) {
            pthread_mutex_lock(&reader->mutex);
            if (!reader->error)
                reader->error = BIRRIASDR_ERROR_NO_DEVICE;
            cancel_transfers(reader);
            mark_all_unlinked(reader);
            pthread_cond_broadcast(&reader->ready);
            pthread_mutex_unlock(&reader->mutex);
            continue;
        }

        struct pollfd pfd = {
            .fd = fd,
            .events = POLLOUT | POLLERR | POLLHUP,
            .revents = 0,
        };
        int pr = poll(&pfd, 1, 10);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            int err = errno;
            pthread_mutex_lock(&reader->mutex);
            if (!reader->error)
                reader->error = map_stream_errno(err);
            cancel_transfers(reader);
            if (err == EBADF || err == ENODEV)
                mark_all_unlinked(reader);
            pthread_cond_broadcast(&reader->ready);
            pthread_mutex_unlock(&reader->mutex);
            continue;
        }

        int reap_err = EAGAIN;
        drain_ready_urbs(reader, fd, &reap_err);
        if (reap_err != EAGAIN) {
            pthread_mutex_lock(&reader->mutex);
            if (reap_err == ENODEV || reap_err == ESHUTDOWN || reap_err == EBADF) {
                if (!reader->error)
                    reader->error = BIRRIASDR_ERROR_NO_DEVICE;
                cancel_transfers(reader);
                mark_all_unlinked(reader);
            } else {
                if (!reader->error)
                    reader->error = map_stream_errno(reap_err);
                cancel_transfers(reader);
            }
            pthread_cond_broadcast(&reader->ready);
            pthread_mutex_unlock(&reader->mutex);
        } else if (pr > 0 && (pfd.revents & (POLLERR | POLLHUP))) {
            pthread_mutex_lock(&reader->mutex);
            if (!reader->error)
                reader->error = BIRRIASDR_ERROR_NO_DEVICE;
            cancel_transfers(reader);
            pthread_mutex_unlock(&reader->mutex);

            drain_ready_urbs(reader, fd, &reap_err);

            pthread_mutex_lock(&reader->mutex);
            mark_all_unlinked(reader);
            pthread_cond_broadcast(&reader->ready);
            pthread_mutex_unlock(&reader->mutex);
        }
    }
}

int bs_reader_create(birriasdr_dev_t *dev, unsigned depth, struct bs_reader **out)
{
    struct bs_reader *reader = calloc(1, sizeof(*reader));
    *out = NULL;
    if (!reader)
        return BIRRIASDR_ERROR_NO_MEMORY;
    reader->dev = dev;
    reader->backpressure = dev->stream_continuous && dev->recovery_limit &&
                           dev->recovery_callback;
    reader->depth = depth;
    reader->capacity = depth < 16 ? depth * 4 : 64;
    if (pthread_mutex_init(&reader->mutex, NULL)) {
        free(reader);
        return BIRRIASDR_ERROR_IO;
    }
    if (pthread_cond_init(&reader->ready, NULL)) {
        pthread_mutex_destroy(&reader->mutex);
        free(reader);
        return BIRRIASDR_ERROR_IO;
    }
    reader->slots = calloc(depth, sizeof(*reader->slots));
    reader->queue = malloc((size_t)reader->capacity * BS_USB_BYTES);
    reader->lengths = calloc(reader->capacity, sizeof(*reader->lengths));
    if (!reader->slots || !reader->queue || !reader->lengths)
        goto allocation_failed;
    memset(reader->queue, 0, (size_t)reader->capacity * BS_USB_BYTES);
    for (unsigned i = 0; i < depth; ++i) {
        struct transfer_slot *slot = &reader->slots[i];
        slot->reader = reader;
        slot->urb = calloc(1, sizeof(*slot->urb));
        slot->buf = malloc(BS_USB_BYTES);
        if (!slot->urb || !slot->buf)
            goto allocation_failed;
        memset(slot->buf, 0, BS_USB_BYTES);
    }
    *out = reader;
    return 0;
allocation_failed:
    bs_reader_destroy(reader);
    return BIRRIASDR_ERROR_NO_MEMORY;
}

int bs_reader_start(struct bs_reader *reader)
{
    int result = 0;
    for (unsigned i = 0; i < reader->depth; ++i) {
        submit_slot(&reader->slots[i]);
        if (reader->error) {
            result = reader->error;
            break;
        }
    }
    if (pthread_create(&reader->thread, NULL, pump_events, reader)) {
        reader->error = BIRRIASDR_ERROR_IO;
        cancel_transfers(reader);
        pump_events(reader);
        return reader->error;
    }
    reader->started = true;
    return result;
}

int bs_reader_take(struct bs_reader *reader, uint8_t *data, size_t *length, unsigned timeout_ms)
{
    struct timespec deadline;
    int result = 0;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += (time_t)(timeout_ms / 1000u);
    deadline.tv_nsec += (long)(timeout_ms % 1000u) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }
    *length = 0;
    pthread_mutex_lock(&reader->mutex);
    while (!reader->count && !reader->error) {
        int wait = pthread_cond_timedwait(&reader->ready, &reader->mutex, &deadline);
        if (wait == ETIMEDOUT) {
            result = BIRRIASDR_ERROR_TIMEOUT;
            break;
        }
        if (wait) {
            result = BIRRIASDR_ERROR_IO;
            break;
        }
    }
    if (reader->error)
        result = reader->error;
    if (!result && reader->count) {
        *length = reader->lengths[reader->head];
        memcpy(data, reader->queue + (size_t)reader->head * BS_USB_BYTES, *length);
        reader->head = (reader->head + 1) % reader->capacity;
        --reader->count;
        resume_transfers(reader);
    }
    pthread_mutex_unlock(&reader->mutex);
    return result;
}

void bs_reader_destroy(struct bs_reader *reader)
{
    if (!reader)
        return;
    if (reader->started) {
        pthread_mutex_lock(&reader->mutex);
        cancel_transfers(reader);
        pthread_mutex_unlock(&reader->mutex);
        pthread_join(reader->thread, NULL);
    }
    if (reader->slots) {
        for (unsigned i = 0; i < reader->depth; ++i) {
            free(reader->slots[i].buf);
            free(reader->slots[i].urb);
        }
    }
    free(reader->slots);
    free(reader->queue);
    free(reader->lengths);
    pthread_cond_destroy(&reader->ready);
    pthread_mutex_destroy(&reader->mutex);
    free(reader);
}
