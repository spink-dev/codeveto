#pragma once
#include <stddef.h>

#if 0
/* Old parser, kept for reference until the benchmark moves. */
static int parse_old(const char *s) { return s[0]; }
#endif

#pragma GCC diagnostic push
/* Reviewed: the cast keeps the ABI of the 1.x release. */
int parse_count(const char *s, size_t len)
{
    int n = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == ',') {
            n++;
        }
    }
    return n;
}
#pragma GCC diagnostic pop
