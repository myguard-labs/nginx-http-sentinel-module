/*
 * Copyright (c) 2026 Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * fuzz_botua.c -- libFuzzer target for the bot-UA substring scanner.
 *
 * Fuzz surface: sentinel_scan_botua(), the same request-independent
 * translation unit called by the live module.
 *
 * What is fuzzed:
 *   The linear substring scan (ua_contains) over every entry in
 *   good_ua_substrings[] and bad_ua_substrings[].  The fuzzer feeds
 *   arbitrary bytes as the User-Agent value.
 *
 * Build: see ci/fuzz/build.sh
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "sentinel_scan.h"

#define BOTUA_EXACT_BAD_TOKEN   "nikto"
#define BOTUA_REGRESSION_MARKER "botua-exact-bad-token\n"

/* -------------------------------------------------------------------------
 * libFuzzer entry point.
 * ---------------------------------------------------------------------- */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned char  *buf;

    if (size == sizeof(BOTUA_REGRESSION_MARKER) - 1
        && memcmp(data, BOTUA_REGRESSION_MARKER, size) == 0
        && sentinel_scan_botua((const unsigned char *) BOTUA_EXACT_BAD_TOKEN,
                               sizeof(BOTUA_EXACT_BAD_TOKEN) - 1)
           != SENTINEL_UA_BOT)
    {
        abort();
    }

    if (size == 0) {
        (void) sentinel_scan_botua(NULL, 0);
        return 0;
    }

    buf = malloc(size);
    if (buf == NULL) {
        return 0;
    }

    memcpy(buf, data, size);
    (void) sentinel_scan_botua(buf, size);
    free(buf);

    return 0;
}
