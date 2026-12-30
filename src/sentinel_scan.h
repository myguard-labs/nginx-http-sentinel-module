/*
 * Copyright (c) 2026 Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Byte-oriented decision seams shared by the live module, unit tests and
 * fuzzers. Keep nginx request plumbing, allocation and logging out of here.
 */

#ifndef SENTINEL_SCAN_H
#define SENTINEL_SCAN_H

#include <stddef.h>

typedef enum {
    SENTINEL_UA_NEUTRAL = 0,
    SENTINEL_UA_KNOWN_GOOD,
    SENTINEL_UA_BOT
} sentinel_ua_verdict_e;

/*
 * Classify exactly len User-Agent bytes. NULL/empty and values shorter than
 * five bytes retain the module's existing suspicious-UA behaviour.
 */
sentinel_ua_verdict_e sentinel_scan_botua(const unsigned char *data,
    size_t len);

#endif /* SENTINEL_SCAN_H */
