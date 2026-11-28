#ifndef KVSTORE_CONFIG_H
#define KVSTORE_CONFIG_H

/*
 * Configuration file reader.
 *
 * The reader is deliberately small: one "key = value" pair per line,
 * '#' starts a comment, and values are copied into fixed-size buffers
 * with snprintf (never strcpy) so an over-long entry is an error, not an
 * overflow.
 */

#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

struct config;

/* Log levels used by log_message(). */
enum log_level {
    LOG_DEBUG,
    LOG_INFO,
    LOG_WARNING,
    LOG_ERROR
};

struct config *config_load(const char *path, int *error);
const char *config_get(const struct config *cfg, const char *key,
                       const char *fallback);
long config_get_long(const struct config *cfg, const char *key, long fallback);
void config_dump(const struct config *cfg, FILE *out);
void config_print_usage(FILE *out);
void config_free(struct config *cfg);

/* printf-style logging; the format is checked by the compiler. */
void log_message(enum log_level level, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;

/* A portable replacement for strlcpy(): returns strlen(src). */
size_t kv_strlcpy(char *dst, const char *src, size_t size);

#define KV_ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define KV_ZERO(p) memset((p), 0, sizeof(*(p)))

#ifdef __cplusplus
}
#endif

#endif /* KVSTORE_CONFIG_H */
