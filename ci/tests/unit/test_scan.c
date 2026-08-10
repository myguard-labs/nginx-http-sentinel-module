/* Unit tests for the real src/sentinel_scan.c decision seam. */

#include "sentinel_scan.h"

#include <stdio.h>
#include <string.h>

static unsigned failures;
static unsigned checks;

static void
check(int condition, const char *name)
{
    checks++;
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    }
}

static sentinel_ua_verdict_e
scan(const char *value)
{
    return sentinel_scan_botua((const unsigned char *) value, strlen(value));
}

int
main(void)
{
    /* Mutation: lower the minimum from 5 to 4; the four-byte case goes red. */
    check(sentinel_scan_botua(NULL, 0) == SENTINEL_UA_BOT, "NULL is suspicious");
    check(sentinel_scan_botua(NULL, 16) == SENTINEL_UA_BOT,
          "NULL with nonzero length is suspicious");
    check(scan("") == SENTINEL_UA_BOT, "empty is suspicious");
    check(scan("abcd") == SENTINEL_UA_BOT, "four bytes is suspicious");
    check(scan("abcde") == SENTINEL_UA_NEUTRAL, "five clean bytes are neutral");

    /* Mutation: disable the good-token loop; both good assertions go red. */
    check(scan("Googlebot") == SENTINEL_UA_KNOWN_GOOD, "exact good token");
    check(scan("Mozilla Googlebot-News/1.0") == SENTINEL_UA_KNOWN_GOOD,
          "embedded good token");
    check(scan("Googlebot sqlmap") == SENTINEL_UA_KNOWN_GOOD,
          "known-good precedence is preserved");

    /* Mutation: invert the bad-token equality; these bad cases go red. */
    check(scan("sqlmap") == SENTINEL_UA_BOT, "exact bad token");
    check(scan("Mozilla/5.0 curl/7.88") == SENTINEL_UA_BOT,
          "embedded bad token");
    check(scan("WordPress/6.7") == SENTINEL_UA_BOT, "domain-specific bad token");

    /* Mutation: change the substring loop bound from <= to <; exact match fails. */
    check(scan("nmap") == SENTINEL_UA_BOT, "minimum-length exact token");
    check(scan("xnmap") == SENTINEL_UA_BOT, "token ending at input boundary");
    check(scan("nmapx") == SENTINEL_UA_BOT, "token starting at input boundary");

    check(scan("SQLMAP") == SENTINEL_UA_NEUTRAL, "matching remains case-sensitive");
    check(scan("Googlebo") == SENTINEL_UA_NEUTRAL, "truncated good token is neutral");
    check(scan("Googleboz") == SENTINEL_UA_NEUTRAL,
          "same-prefix good token mismatch is neutral");
    check(scan("ordinary-browser") == SENTINEL_UA_NEUTRAL, "clean UA is neutral");


    if (failures != 0) {
        fprintf(stderr, "%u/%u scan checks failed\n", failures, checks);
        return 1;
    }

    printf("OK: %u sentinel scan checks passed\n", checks);
    return 0;
}
