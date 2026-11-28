/*
 * log.c - timestamped logging to stderr and syslog.
 *
 * Every message goes through a format string literal checked by the
 * compiler; user text is always an argument ("%s"), never the format.
 */

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <time.h>

#include "config.h"

static enum log_level min_level = LOG_INFO;
static int use_syslog;

static const char *level_names[] = {"debug", "info", "warning", "error"};

static int level_priority(enum log_level level)
{
    switch (level) {
    case LOG_DEBUG:
        return LOG_DEBUG + 7;
    case LOG_INFO:
        return 6;
    case LOG_WARNING:
        return 4;
    default:
        return 3;
    }
}

void log_init(enum log_level level, int to_syslog)
{
    min_level = level;
    use_syslog = to_syslog;
    if (use_syslog)
        openlog("kvstored", LOG_PID | LOG_NDELAY, LOG_DAEMON);
}

size_t kv_strlcpy(char *dst, const char *src, size_t size)
{
    size_t len = strlen(src);

    if (size != 0) {
        size_t n = len >= size ? size - 1 : len;
        memcpy(dst, src, n);
        dst[n] = '\0';
    }
    return len;
}

static void format_time(char *buf, size_t size)
{
    time_t now = time(NULL);
    struct tm tm;

    if (localtime_r(&now, &tm) == NULL || strftime(buf, size, "%Y-%m-%d %H:%M:%S", &tm) == 0)
        kv_strlcpy(buf, "-", size);
}

void log_message(enum log_level level, const char *fmt, ...)
{
    char stamp[32];
    char text[1024];
    va_list ap;

    if (level < min_level)
        return;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);

    if (use_syslog) {
        syslog(level_priority(level), "%s", text);
        return;
    }
    format_time(stamp, sizeof stamp);
    fprintf(stderr, "%s [%s] %s\n", stamp, level_names[level], text);
}

void log_hexdump(const void *data, size_t len)
{
    const unsigned char *p = data;
    char line[80];
    size_t i, off;

    for (off = 0; off < len; off += 16) {
        int pos = snprintf(line, sizeof line, "%08zx ", off);

        for (i = 0; i < 16 && off + i < len && pos > 0 && (size_t)pos < sizeof line; i++)
            pos += snprintf(line + pos, sizeof line - (size_t)pos, " %02x", p[off + i]);
        log_message(LOG_DEBUG, "%s", line);
    }
}

void log_close(void)
{
    if (use_syslog)
        closelog();
}
