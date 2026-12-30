/*
 * Copyright (c) 2026 Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * sentinel_scan.c -- request-independent byte scanners.
 *
 * This translation unit is linked unchanged into the nginx module and its
 * fuzz and unit consumers. It deliberately has no nginx request types, logging,
 * allocation or I/O, so tests cannot drift behind a private implementation.
 */

#include "sentinel_scan.h"

#include <string.h>

typedef struct {
    const unsigned char  *data;
    size_t                len;
} sentinel_scan_token_t;

#define SENTINEL_TOKEN(value)                                                \
    { (const unsigned char *) value, sizeof(value) - 1 }

static const sentinel_scan_token_t good_ua_substrings[] = {
    SENTINEL_TOKEN("Googlebot"),
    SENTINEL_TOKEN("Googlebot-Image"),
    SENTINEL_TOKEN("Googlebot-News"),
    SENTINEL_TOKEN("Googlebot-Video"),
    SENTINEL_TOKEN("Bingbot"),
    SENTINEL_TOKEN("Slurp"),
    SENTINEL_TOKEN("DuckDuckBot"),
    SENTINEL_TOKEN("Baiduspider"),
    SENTINEL_TOKEN("YandexBot"),
    SENTINEL_TOKEN("facebot"),
    SENTINEL_TOKEN("ia_archiver"),
    SENTINEL_TOKEN("UptimeRobot"),
    SENTINEL_TOKEN("Pingdom"),
};

static const sentinel_scan_token_t bad_ua_substrings[] = {
    SENTINEL_TOKEN("sqlmap"),
    SENTINEL_TOKEN("nikto"),
    SENTINEL_TOKEN("nmap"),
    SENTINEL_TOKEN("masscan"),
    SENTINEL_TOKEN("ZGrab"),
    SENTINEL_TOKEN("zgrab"),
    SENTINEL_TOKEN("Nuclei"),
    SENTINEL_TOKEN("nuclei"),
    SENTINEL_TOKEN("python-requests"),
    SENTINEL_TOKEN("Go-http-client/1.1"),
    SENTINEL_TOKEN("curl/7"),
    SENTINEL_TOKEN("libwww-perl"),
    SENTINEL_TOKEN("WPScan"),
    SENTINEL_TOKEN("wpscan"),
    SENTINEL_TOKEN("Acunetix"),
    SENTINEL_TOKEN("acunetix"),
    SENTINEL_TOKEN("Metasploit"),
    SENTINEL_TOKEN("metasploit"),
    SENTINEL_TOKEN("Burp"),
    SENTINEL_TOKEN("dirbuster"),
    SENTINEL_TOKEN("DirBuster"),
    SENTINEL_TOKEN("gobuster"),
    SENTINEL_TOKEN("ffuf"),
    SENTINEL_TOKEN("feroxbuster"),
    SENTINEL_TOKEN("WordPress/"),
};

#define SENTINEL_BOT_UA_MIN_LEN  5

static int
sentinel_scan_contains(const unsigned char *data, size_t len,
    const unsigned char *token, size_t token_len)
{
    size_t  i;

    if (token_len == 0 || token_len > len) {
        return 0;
    }

    for (i = 0; i <= len - token_len; i++) {
        if (data[i] == token[0]
            && memcmp(data + i, token, token_len) == 0)
        {
            return 1;
        }
    }

    return 0;
}

sentinel_ua_verdict_e
sentinel_scan_botua(const unsigned char *data, size_t len)
{
    size_t  i;

    if (data == NULL || len < SENTINEL_BOT_UA_MIN_LEN) {
        return SENTINEL_UA_BOT;
    }

    for (i = 0; i < sizeof(good_ua_substrings) / sizeof(good_ua_substrings[0]);
         i++)
    {
        if (sentinel_scan_contains(data, len, good_ua_substrings[i].data,
                                   good_ua_substrings[i].len))
        {
            return SENTINEL_UA_KNOWN_GOOD;
        }
    }

    for (i = 0; i < sizeof(bad_ua_substrings) / sizeof(bad_ua_substrings[0]);
         i++)
    {
        if (sentinel_scan_contains(data, len, bad_ua_substrings[i].data,
                                   bad_ua_substrings[i].len))
        {
            return SENTINEL_UA_BOT;
        }
    }

    return SENTINEL_UA_NEUTRAL;
}
