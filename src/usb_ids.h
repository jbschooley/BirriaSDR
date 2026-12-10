/* SPDX-License-Identifier: BSD-3-Clause-Clear
 * Copyright (c) 2026 Luigi C.
 */
#ifndef BIRRIASDR_USB_IDS_H
#define BIRRIASDR_USB_IDS_H

#include "internal.h"

/* Enumerate known identities without assuming identical RF wiring across boards. */
static const struct bs_usb_id bs_usb_devices[] = {
    {0x3574, 0x6211, "COMFAST MT7961 / MT7972", &bs_mt7921_backend, true, 0, 0},
    /* The tested EDUP AX3000 cannot calibrate below 2179 MHz. */
    {0x0e8d, 0x7961, "MediaTek MT7961 / MT7972, generic ID", &bs_mt7921_backend, true,
     UINT64_C(2190000000), 0},
    {0x0e8d, 0x7925, "MT7925 USB (not implemented)", &bs_mt7925_backend, false, 0, 0},
    {0x0846, 0x9050, "Netgear A8500 MT7925 (not implemented)", &bs_mt7925_backend, false, 0, 0},
    {0x0846, 0x9072, "Netgear A9000 MT7925 (not implemented)", &bs_mt7925_backend, false, 0, 0}
};

/* A NULL match excludes arbitrary Wi-Fi devices from probing or register writes. */
static inline const struct bs_usb_id *bs_find_usb_id(uint16_t vid, uint16_t pid)
{
    for (size_t i = 0; i < sizeof(bs_usb_devices) / sizeof(bs_usb_devices[0]); ++i)
        if (bs_usb_devices[i].vid == vid && bs_usb_devices[i].pid == pid)
            return &bs_usb_devices[i];
    return NULL;
}

#endif
