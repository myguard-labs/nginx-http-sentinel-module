/*
 * Copyright (c) 2026 Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * fuzz_feed.c -- libFuzzer target for the CrowdSec feed parser.
 *
 * This target compiles the production parser from src/sentinel_feed.c.  The
 * parser's nginx integration is intentionally excluded with
 * FUZZ_FEED_PARSE_ONLY; the narrow shim below covers only parser dependencies.
 * Do not copy parser code here: a fuzzer of a duplicate can remain green after
 * the production parser regresses.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

typedef unsigned char   u_char;
typedef intptr_t        ngx_int_t;
typedef uintptr_t       ngx_uint_t;
typedef int             ngx_flag_t;

#define NGX_OK        0
#define NGX_ERROR    -1
#define NGX_DECLINED -2
#define NGX_BUSY     -3

typedef struct {
    u_char  *data;
    size_t   len;
} ngx_str_t;

typedef void ngx_log_t;

#define NGX_LOG_WARN  4
#define NGX_LOG_INFO  7
#define ngx_log_error(level, log, err, fmt, ...)  ((void) 0)
#define ngx_strncmp(s1, s2, n)   strncmp((char *) (s1), (char *) (s2), (n))
#define ngx_memcpy(dst, src, n)  memcpy((dst), (src), (n))

static ngx_int_t
ngx_atoi(u_char *p, size_t len)
{
    ngx_uint_t  val;

    if (len == 0) {
        return NGX_ERROR;
    }
    for (val = 0; len--; p++) {
        if (*p < '0' || *p > '9') {
            return NGX_ERROR;
        }
        val = val * 10 + (*p - '0');
        if (val > 0x7fffffff) {
            return NGX_ERROR;
        }
    }
    return (ngx_int_t) val;
}

static in_addr_t
ngx_inet_addr(u_char *text, size_t len)
{
    u_char  tmp[16];

    if (len == 0 || len >= sizeof(tmp)) {
        return INADDR_NONE;
    }
    memcpy(tmp, text, len);
    tmp[len] = '\0';
    return inet_addr((char *) tmp);
}

static ngx_int_t
ngx_inet6_addr(u_char *p, size_t len, u_char *addr)
{
    u_char  tmp[INET6_ADDRSTRLEN + 1];

    if (len == 0 || len >= sizeof(tmp)) {
        return NGX_ERROR;
    }
    memcpy(tmp, p, len);
    tmp[len] = '\0';
    return (inet_pton(AF_INET6, (char *) tmp, addr) == 1) ? NGX_OK : NGX_ERROR;
}

#define NGX_SOCKADDR_STRLEN  128

static size_t
ngx_inet_ntop(int family, void *addr, u_char *text, size_t len)
{
    if (inet_ntop(family, addr, (char *) text, (socklen_t) len) == NULL) {
        return 0;
    }
    return strlen((char *) text);
}

static size_t
ngx_inet6_ntop(u_char *p, u_char *text, size_t len)
{
    if (inet_ntop(AF_INET6, p, (char *) text, (socklen_t) len) == NULL) {
        return 0;
    }
    return strlen((char *) text);
}

static uint32_t
ngx_crc32_long(u_char *p, size_t len)
{
    uint32_t  crc = 0xffffffff;

    while (len--) {
        uint32_t  b = *p++;
        uint32_t  k;

        for (k = 0; k < 8; k++) {
            uint32_t  bit = (crc ^ b) & 1;
            crc >>= 1;
            if (bit) {
                crc ^= 0xedb88320;
            }
            b >>= 1;
        }
    }
    return crc ^ 0xffffffff;
}

#define NGX_SENTINEL_CS_NONE              0
#define NGX_SENTINEL_CS_BAN               1
#define NGX_SENTINEL_CS_CAPTCHA           2
#define NGX_SENTINEL_CS_THROTTLE          3
#define NGX_SENTINEL_DIGEST_LEN           32
#define NGX_SENTINEL_FEED_HEADER          "# sentinel-crowdsec-feed v1"
#define NGX_SENTINEL_FEED_MALFORMED_DENOM 4
#define NGX_SENTINEL_FEED_APPLY_BATCH     256

typedef struct { long lock; } ngx_shmtx_t;
static void ngx_shmtx_lock(ngx_shmtx_t *m) { (void) m; }
static void ngx_shmtx_unlock(ngx_shmtx_t *m) { (void) m; }

typedef struct { ngx_shmtx_t mutex; } ngx_slab_pool_t;
typedef struct { ngx_uint_t cs_generation; } ngx_sentinel_shctx_t;
typedef struct {
    ngx_str_t              name;
    void                  *shm_zone;
    ngx_sentinel_shctx_t  *sh;
    ngx_slab_pool_t       *shpool;
} ngx_sentinel_zone_t;

static ngx_int_t
sentinel_shm_crowdsec_upsert(ngx_sentinel_zone_t *zone, ngx_str_t *key,
    time_t expiry, u_char action, ngx_uint_t generation, time_t now,
    u_char redis_pulled)
{
    (void) zone; (void) key; (void) expiry; (void) action;
    (void) generation; (void) now; (void) redis_pulled;
    return NGX_OK;
}

static ngx_uint_t
sentinel_shm_crowdsec_sweep(ngx_sentinel_zone_t *zone, ngx_uint_t generation,
    ngx_uint_t batch)
{
    (void) zone; (void) generation; (void) batch;
    return 0;
}

#define SHA256_DIGEST_LENGTH 32
static u_char *
SHA256(const u_char *data, size_t len, u_char *out)
{
    (void) data;
    (void) len;
    memset(out, 0, SHA256_DIGEST_LENGTH);
    return out;
}

/* Compile the parser from the same source that nginx links. */
#define SENTINEL_H
#define FUZZ_FEED_PARSE_ONLY
#include "../../src/sentinel_feed.c"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static ngx_sentinel_shctx_t  shctx;
    static ngx_slab_pool_t       shpool;
    static ngx_sentinel_zone_t   zone;
    u_char                      *buf;

    zone.sh = &shctx;
    zone.shpool = &shpool;

    buf = malloc(size + 1);
    if (buf == NULL) {
        return 0;
    }
    memcpy(buf, data, size);
    buf[size] = '\0';
    (void) sentinel_feed_parse(&zone, NULL, buf, size, 3600, 1700000000);
    free(buf);
    return 0;
}
