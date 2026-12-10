/* SPDX-License-Identifier: BSD-3-Clause-Clear
 * Copyright (c) 2026 Luigi C.
 */
#include "usb_ids.h"
#include <errno.h>
#include <linux/usbdevice_fs.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

const struct bs_usb_id *bs_lookup_id(uint16_t vid, uint16_t pid)
{
    return bs_find_usb_id(vid, pid);
}

static int map_errno(int err)
{
    switch (err) {
    case 0:
        return 0;
    case ENODEV:
    case ESHUTDOWN:
        return BIRRIASDR_ERROR_NO_DEVICE;
    case ETIMEDOUT:
        return BIRRIASDR_ERROR_TIMEOUT;
    case EACCES:
    case EPERM:
        return BIRRIASDR_ERROR_ACCESS;
    case EBUSY:
        return BIRRIASDR_ERROR_BUSY;
    case ENOMEM:
        return BIRRIASDR_ERROR_NO_MEMORY;
    default:
        return BIRRIASDR_ERROR_IO;
    }
}

int bs_usb_error(int error)
{
    if (error == 0)
        return 0;
    return map_errno(error < 0 ? -error : error);
}

static int ioctl_retry(int fd, unsigned long req, void *arg)
{
    int ret;
    do {
        ret = ioctl(fd, (unsigned int)req, arg);
    } while (ret < 0 && errno == EINTR);
    return ret;
}

int bs_control(birriasdr_dev_t *dev, uint8_t type, uint8_t request,
               uint16_t value, uint16_t index, uint8_t *data, uint16_t length)
{
    if (!dev || (length > 0 && !data))
        return BIRRIASDR_ERROR_INVALID;
    if (dev->usb_lost || dev->usb_fd < 0)
        return BIRRIASDR_ERROR_NO_DEVICE;
    struct usbdevfs_ctrltransfer ctrl = {
        .bRequestType = type,
        .bRequest = request,
        .wValue = value,
        .wIndex = index,
        .wLength = length,
        .timeout = 1000,
        .data = data,
    };
    int ret = ioctl_retry(dev->usb_fd, USBDEVFS_CONTROL, &ctrl);
    if (ret < 0)
        return map_errno(errno);
    return ret == (int)length ? 0 : BIRRIASDR_ERROR_IO;
}

static int usb_read32(void *context, enum bs_space space, uint32_t address, uint32_t *value)
{
    birriasdr_dev_t *dev = context;
    uint8_t bytes[4];
    uint8_t type = space == BS_UHW ? 0xde : space == BS_BRIDGE ? 0xc0 : 0xdf;
    uint8_t request = space == BS_UHW ? 0x01 : 0x63;
    BS_TRY(bs_control(dev, type, request, (uint16_t)(address >> 16),
                       (uint16_t)address, bytes, sizeof(bytes)));
    *value = bs_get_le32(bytes);
    return 0;
}

static int usb_write32(void *context, enum bs_space space, uint32_t address, uint32_t value)
{
    birriasdr_dev_t *dev = context;
    uint8_t bytes[4];
    uint8_t type = space == BS_UHW ? 0x5e : space == BS_BRIDGE ? 0x40 : 0x5f;
    uint8_t request = space == BS_UHW ? 0x02 : 0x66;
    bs_put_le32(bytes, value);
    return bs_control(dev, type, request, (uint16_t)(address >> 16),
                      (uint16_t)address, bytes, sizeof(bytes));
}

int bs_bulk_out(birriasdr_dev_t *dev, uint8_t ep, const uint8_t *data, int length)
{
    if (!dev || length < 0 || (length > 0 && !data))
        return BIRRIASDR_ERROR_INVALID;
    if (dev->usb_lost || dev->usb_fd < 0)
        return BIRRIASDR_ERROR_NO_DEVICE;
    int sent = 0;
    while (sent < length) {
        int chunk = length - sent;
        if (chunk > 16384)
            chunk = 16384;
        struct usbdevfs_bulktransfer bulk = {
            .ep = ep,
            .len = (unsigned int)chunk,
            .timeout = 3000,
            .data = (void *)(uintptr_t)(data + sent),
        };
        int ret = ioctl_retry(dev->usb_fd, USBDEVFS_BULK, &bulk);
        if (ret < 0)
            return map_errno(errno);
        if (ret != chunk)
            return BIRRIASDR_ERROR_IO;
        sent += ret;
    }
    return sent == length ? 0 : BIRRIASDR_ERROR_IO;
}

int bs_bulk_in(birriasdr_dev_t *dev, uint8_t ep, uint8_t *data, int length,
               int *actual, unsigned timeout_ms)
{
    if (actual)
        *actual = 0;
    if (!dev || length < 0 || (length > 0 && !data))
        return BIRRIASDR_ERROR_INVALID;
    if (dev->usb_lost || dev->usb_fd < 0)
        return BIRRIASDR_ERROR_NO_DEVICE;
    unsigned int len = (unsigned int)(length > 16384 ? 16384 : length);
    struct usbdevfs_bulktransfer bulk = {
        .ep = ep,
        .len = len,
        .timeout = timeout_ms,
        .data = data,
    };
    int ret = ioctl_retry(dev->usb_fd, USBDEVFS_BULK, &bulk);
    if (actual)
        *actual = ret >= 0 ? ret : 0;
    if (ret < 0)
        return map_errno(errno);
    return 0;
}

static int reap_matching_urb(int fd, struct usbdevfs_urb *urb, int *actual, int *status)
{
    void *completed = NULL;
    while (ioctl_retry(fd, USBDEVFS_REAPURBNDELAY, &completed) == 0) {
        if (completed == urb) {
            *actual = urb->actual_length;
            *status = urb->status;
            return 1;
        }
        completed = NULL;
    }
    return errno == EAGAIN ? 0 : map_errno(errno);
}

static int drain_one_urb(int fd, uint8_t ep, uint8_t *buf, size_t *buf_len,
                         int *actual, int *status)
{
    struct usbdevfs_urb urb = {0};

    urb.type = USBDEVFS_URB_TYPE_BULK;
    urb.endpoint = ep;
    urb.buffer = buf;
    urb.buffer_length = (int)*buf_len;
    urb.usercontext = &urb;

    if (ioctl_retry(fd, USBDEVFS_SUBMITURB, &urb) < 0) {
        if ((errno == EINVAL || errno == ENOMEM) && *buf_len > 16384u) {
            *buf_len = 16384u;
            urb.buffer_length = (int)*buf_len;
            if (ioctl_retry(fd, USBDEVFS_SUBMITURB, &urb) < 0)
                return map_errno(errno);
        } else {
            return map_errno(errno);
        }
    }

    uint64_t wait_until = bs_now_ns() + UINT64_C(10000000);
    for (;;) {
        int reaped = reap_matching_urb(fd, &urb, actual, status);
        if (reaped != 0)
            return reaped > 0 ? 0 : reaped;
        uint64_t now = bs_now_ns();
        if (now >= wait_until)
            break;
        int ms = (int)((wait_until - now + UINT64_C(999999)) / UINT64_C(1000000));
        if (ms < 1)
            ms = 1;
        struct pollfd pfd = {.fd = fd, .events = POLLOUT | POLLERR | POLLHUP, .revents = 0};
        int pr = poll(&pfd, 1, ms);
        if (pr < 0 && errno != EINTR)
            break;
        if (pr > 0 && (pfd.revents & (POLLERR | POLLHUP)))
            break;
    }

    if (ioctl_retry(fd, USBDEVFS_DISCARDURB, &urb) < 0 &&
        (errno == ENODEV || errno == ESHUTDOWN)) {
        int reaped = reap_matching_urb(fd, &urb, actual, status);
        return reaped > 0 ? 0 : (reaped < 0 ? reaped : BIRRIASDR_ERROR_NO_DEVICE);
    }

    uint64_t reap_until = bs_now_ns() + UINT64_C(200000000);
    for (;;) {
        int reaped = reap_matching_urb(fd, &urb, actual, status);
        if (reaped != 0)
            return reaped > 0 ? 0 : reaped;
        if (bs_now_ns() >= reap_until)
            return BIRRIASDR_ERROR_NO_DEVICE;
        struct pollfd pfd = {.fd = fd, .events = POLLOUT | POLLERR | POLLHUP, .revents = 0};
        int pr = poll(&pfd, 1, 10);
        if (pr > 0 && (pfd.revents & (POLLERR | POLLHUP))) {
            reaped = reap_matching_urb(fd, &urb, actual, status);
            return reaped > 0 ? 0 : (reaped < 0 ? reaped : BIRRIASDR_ERROR_NO_DEVICE);
        }
        if (pr < 0 && errno != EINTR)
            return map_errno(errno);
    }
}

int bs_usb_prepare_endpoints(birriasdr_dev_t *dev)
{
    if (!dev)
        return BIRRIASDR_ERROR_INVALID;
    if (dev->usb_lost || dev->usb_fd < 0)
        return BIRRIASDR_ERROR_NO_DEVICE;
    size_t buf_len = 65536u;
    uint8_t *buf = malloc(buf_len);
    if (!buf)
        return BIRRIASDR_ERROR_NO_MEMORY;

    uint64_t deadline = bs_now_ns() + UINT64_C(250000000);
    for (unsigned i = 0; i < 64 && bs_now_ns() < deadline; ++i) {
        int actual = 0;
        int status = 0;
        int rc = drain_one_urb(dev->usb_fd, dev->ep_in, buf, &buf_len, &actual, &status);
        if (rc < 0) {
            free(buf);
            return rc;
        }
        if (status == -ENODEV || status == -ESHUTDOWN) {
            free(buf);
            return BIRRIASDR_ERROR_NO_DEVICE;
        }
        if (actual == 0 && (status == -ENOENT || status == -ECONNRESET ||
                            status == -ETIMEDOUT || status == 0)) {
            free(buf);
            return 0;
        }
        if (status != 0 && status != -ENOENT && status != -ECONNRESET &&
            status != -ETIMEDOUT && status != -EOVERFLOW) {
            free(buf);
            return map_errno(-status);
        }
    }
    free(buf);
    return BIRRIASDR_ERROR_TIMEOUT;
}

int bs_usb_recover(birriasdr_dev_t *dev)
{
    if (!dev)
        return BIRRIASDR_ERROR_INVALID;
    if (dev->usb_lost || dev->usb_fd < 0)
        return BIRRIASDR_ERROR_NO_DEVICE;
    if (ioctl_retry(dev->usb_fd, USBDEVFS_RESET, NULL) < 0) {
        if (errno == ENODEV || errno == ESHUTDOWN) {
            dev->usb_lost = true;
            dev->touched = false;
            return BIRRIASDR_ERROR_NO_DEVICE;
        }
        return map_errno(errno);
    }
    unsigned int iface = (unsigned int)dev->interface_number;
    if (ioctl_retry(dev->usb_fd, USBDEVFS_CLAIMINTERFACE, &iface) < 0 && errno != EBUSY) {
        if (errno == ENODEV || errno == ESHUTDOWN) {
            dev->usb_lost = true;
            dev->touched = false;
            return BIRRIASDR_ERROR_NO_DEVICE;
        }
        return map_errno(errno);
    }
    return 0;
}

int bs_usb_open_fd(birriasdr_dev_t **out, int fd, uint16_t vid, uint16_t pid,
                   int iface, uint8_t ep_in, uint8_t ep_cmd, uint8_t ep_dl,
                   bool highspeed_only)
{
    if (!out)
        return BIRRIASDR_ERROR_INVALID;
    *out = NULL;
    if (fd < 0 || iface < 0 || !(ep_in & 0x80u) ||
        !ep_cmd || (ep_cmd & 0x80u) || !ep_dl || (ep_dl & 0x80u))
        return BIRRIASDR_ERROR_INVALID;

    const struct bs_usb_id *id = bs_lookup_id(vid, pid);
    if (!id || !id->qualified || !(id->backend->capabilities & BIRRIASDR_CAP_RX))
        return BIRRIASDR_ERROR_UNSUPPORTED;

    birriasdr_dev_t *dev = calloc(1, sizeof(*dev));
    if (!dev)
        return BIRRIASDR_ERROR_NO_MEMORY;

    if (pthread_mutex_init(&dev->control_mutex, NULL)) {
        free(dev);
        return BIRRIASDR_ERROR_NO_MEMORY;
    }

    atomic_init(&dev->run_state, BS_IDLE);
    atomic_init(&dev->frequency, id->backend->default_frequency);
    dev->gain = (struct birriasdr_gain){1, 4, 0};
    dev->lock_fd = -1;
    dev->usb_fd = fd;
    dev->interface_number = iface;
    dev->ep_in = ep_in;
    dev->ep_command = ep_cmd;
    dev->ep_download = ep_dl;
    dev->usb_highspeed_only = highspeed_only;
    dev->backend = id->backend;
    dev->min_frequency = id->min_frequency;
    dev->max_frequency = id->max_frequency;
    dev->rate = id->backend->default_rate;
    dev->io = (struct bs_io){dev, usb_read32, usb_write32};

    int result = dev->backend->identify(dev);
    if (result < 0) {
        pthread_mutex_destroy(&dev->control_mutex);
        free(dev);
        return result;
    }

    *out = dev;
    return 0;
}

int bs_usb_discover(uint32_t index, struct birriasdr_device_info *info,
                    birriasdr_dev_t *open_device)
{
    (void)index;
    (void)info;
    (void)open_device;
    return BIRRIASDR_ERROR_UNSUPPORTED;
}

void bs_usb_close(birriasdr_dev_t *dev)
{
    if (!dev)
        return;
    /* Java UsbDeviceConnection owns the underlying USB file descriptor. */
    dev->usb_fd = -1;
    if (dev->lock_fd >= 0) {
        close(dev->lock_fd);
        dev->lock_fd = -1;
    }
}
