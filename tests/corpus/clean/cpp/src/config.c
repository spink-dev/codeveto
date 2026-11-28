/*
 * config.c - read a small "key = value" configuration file.
 *
 * Lines are read with fgets(), never gets(); values are copied with
 * snprintf() into fixed buffers and truncation is reported to the caller.
 */

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"

#define CONFIG_LINE_MAX 512
#define CONFIG_USAGE "usage: kvstored [-c FILE] [-p PORT]\n"

struct config_entry {
    char key[64];
    char value[256];
};

struct config {
    struct config_entry *entries;
    size_t count;
    size_t capacity;
};

static char *trim(char *s)
{
    char *end;

    while (isspace((unsigned char)*s))
        s++;
    if (*s == '\0')
        return s;
    end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end))
        end--;
    end[1] = '\0';
    return s;
}

static int config_grow(struct config *cfg)
{
    size_t capacity = cfg->capacity ? cfg->capacity * 2 : 16;
    struct config_entry *entries;

    entries = realloc(cfg->entries, capacity * sizeof(*entries));
    if (entries == NULL)
        return -ENOMEM;
    memset(entries + cfg->capacity, 0,
           (capacity - cfg->capacity) * sizeof(*entries));
    cfg->entries = entries;
    cfg->capacity = capacity;
    return 0;
}

static int config_set(struct config *cfg, const char *key, const char *value)
{
    struct config_entry *entry;
    int n;

    if (cfg->count == cfg->capacity && config_grow(cfg) != 0)
        return -ENOMEM;
    entry = &cfg->entries[cfg->count];
    n = snprintf(entry->key, sizeof entry->key, "%s", key);
    if (n < 0 || (size_t)n >= sizeof entry->key)
        return -ENAMETOOLONG;
    n = snprintf(entry->value, sizeof entry->value, "%s", value);
    if (n < 0 || (size_t)n >= sizeof entry->value)
        return -E2BIG;
    cfg->count++;
    return 0;
}

struct config *config_load(const char *path, int *error)
{
    char line[CONFIG_LINE_MAX];
    struct config *cfg;
    unsigned lineno = 0;
    FILE *fp;

    *error = 0;
    fp = fopen(path, "r");
    if (fp == NULL) {
        *error = -errno;
        return NULL;
    }
    cfg = calloc(1, sizeof(*cfg));
    if (cfg == NULL) {
        fclose(fp);
        *error = -ENOMEM;
        return NULL;
    }
    while (fgets(line, sizeof line, fp) != NULL) {
        char *eq, *key, *value;

        lineno++;
        key = trim(line);
        if (*key == '#' || *key == '\0')
            continue;
        eq = strchr(key, '=');
        if (eq == NULL) {
            fprintf(stderr, "%s:%u: missing '='\n", path, lineno);
            continue;
        }
        *eq = '\0';
        value = trim(eq + 1);
        key = trim(key);
        if (config_set(cfg, key, value) != 0) {
            fprintf(stderr, "%s:%u: entry too long\n", path, lineno);
            *error = -E2BIG;
        }
    }
    fclose(fp);
    return cfg;
}

const char *config_get(const struct config *cfg, const char *key,
                       const char *fallback)
{
    size_t i;

    for (i = 0; i < cfg->count; i++) {
        if (strcmp(cfg->entries[i].key, key) == 0)
            return cfg->entries[i].value;
    }
    return fallback;
}

long config_get_long(const struct config *cfg, const char *key, long fallback)
{
    const char *raw = config_get(cfg, key, NULL);
    char *end;
    long value;

    if (raw == NULL)
        return fallback;
    errno = 0;
    value = strtol(raw, &end, 10);
    if (errno != 0 || *end != '\0') {
        fprintf(stderr, "config: %s is not a number: %s\n", key, raw);
        return fallback;
    }
    return value;
}

void config_print_usage(FILE *out)
{
    fputs(CONFIG_USAGE, out);
    fprintf(out, CONFIG_USAGE);
}

void config_dump(const struct config *cfg, FILE *out)
{
    size_t i;

    for (i = 0; i < cfg->count; i++)
        fprintf(out, "%s = %s\n", cfg->entries[i].key, cfg->entries[i].value);
}

void config_free(struct config *cfg)
{
    if (cfg == NULL)
        return;
    memset(cfg->entries, 0, cfg->capacity * sizeof(*cfg->entries));
    free(cfg->entries);
    free(cfg);
}
