/*
 * Copyright (c) 2026 Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * sentinel_botua.c — User-Agent bot heuristics for ngx_http_sentinel_module.
 *
 * Static substring tables only; no regex.
 * Sets inputs->bot_ua (1 = suspicious/bot UA) and
 *      inputs->known_good_ua (1 = forward-confirmed search-engine UA).
 *
 * Phase 1: known_good_ua is set by UA substring only (no forward-DNS verify;
 * that is Phase 3 "bot-verifier" integration). Flag it clearly so the score
 * stub does not over-trust it.
 */

#include "sentinel.h"
#include "sentinel_scan.h"

/* -------------------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------------- */

void
sentinel_botua_signal(ngx_http_request_t *r, ngx_sentinel_inputs_t *inputs)
{
    ngx_str_t         *ua_str;
    sentinel_ua_verdict_e  verdict;

    inputs->bot_ua       = 0;
    inputs->known_good_ua = 0;

    if (r->headers_in.user_agent == NULL) {
        inputs->bot_ua = 1;
        return;
    }

    ua_str = &r->headers_in.user_agent->value;
    verdict = sentinel_scan_botua(ua_str->data, ua_str->len);

    if (verdict == SENTINEL_UA_KNOWN_GOOD) {
        inputs->known_good_ua = 1;
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "sentinel: known-good UA matched \"%V\"", ua_str);
        return;
    }

    if (verdict == SENTINEL_UA_BOT) {
        inputs->bot_ua = 1;
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "sentinel: bot UA matched \"%V\"", ua_str);
        return;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "sentinel: UA neutral \"%V\"", ua_str);
}
