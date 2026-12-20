// SPDX-License-Identifier: GPL-2.0-or-later
#define _POSIX_C_SOURCE 200809L

#include "native_profile.h"

#include <fcntl.h>
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { max_profile_bytes = 65536 };

static struct json_object *read_profile(const char *path)
{
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        perror(path);
        return NULL;
    }
    struct stat info;
    if (fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_size > max_profile_bytes) {
        fprintf(stderr, "%s: native profile must be a regular file at most %d bytes\n",
                path, max_profile_bytes);
        close(fd);
        return NULL;
    }
    FILE *stream = fdopen(fd, "r");
    if (!stream) {
        perror(path);
        close(fd);
        return NULL;
    }
    char data[max_profile_bytes + 1];
    size_t length = fread(data, 1, sizeof(data), stream);
    bool failed = ferror(stream);
    fclose(stream);
    struct json_tokener *parser = json_tokener_new();
    struct json_object *document = NULL;
    if (parser && !failed && length < sizeof(data)) {
        json_tokener_set_flags(parser, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
        document = json_tokener_parse_ex(parser, data, (int)length);
        if (json_tokener_get_error(parser) != json_tokener_success ||
            json_tokener_get_parse_end(parser) != length) {
            json_object_put(document);
            document = NULL;
        }
    }
    if (parser)
        json_tokener_free(parser);
    if (!document)
        fprintf(stderr, "%s: invalid native profile JSON\n", path);
    return document;
}

static const char *option_text(struct json_object *value)
{
    if (!json_object_is_type(value, json_type_string))
        return NULL;
    size_t length = (size_t)json_object_get_string_len(value);
    const char *text = json_object_get_string(value);
    if (!length || length > 255 || strcspn(text, "\r\n\t") != length)
        return NULL;
    return text;
}

static bool read_option(struct json_object *entry, struct native_dpi_option *option)
{
    if (!json_object_is_type(entry, json_type_object))
        return false;
    struct json_object *scope;
    bool scoped = json_object_object_get_ex(entry, "protocol", &scope);
    option->protocol = scoped ? option_text(scope) : NULL;
    option->name = option_text(json_object_object_get(entry, "name"));
    option->value = option_text(json_object_object_get(entry, "value"));
    return option->name && option->value && (!scoped || option->protocol) &&
        json_object_object_length(entry) == (scoped ? 3 : 2);
}

int native_profile_load(struct native_profile *profile, const char *path)
{
    struct json_object *document = read_profile(path);
    if (!document)
        return -1;
    struct json_object *options = json_object_object_get(document, "options");
    if (!json_object_is_type(document, json_type_object) || json_object_object_length(document) != 1 ||
        !json_object_is_type(options, json_type_array) ||
        json_object_array_length(options) > native_dpi_max_options) {
        fprintf(stderr, "%s: native profile requires an options array with at most %d entries\n",
                path, native_dpi_max_options);
        json_object_put(document);
        return -1;
    }
    profile->document = document;
    profile->config.count = json_object_array_length(options);
    for (size_t i = 0; i < profile->config.count; ++i) {
        if (!read_option(json_object_array_get_idx(options, i), &profile->config.options[i])) {
            fprintf(stderr, "%s: option %zu requires string name and value, with optional protocol\n",
                    path, i + 1);
            native_profile_close(profile);
            return -1;
        }
    }
    return 0;
}

void native_profile_close(struct native_profile *profile)
{
    json_object_put(profile->document);
    profile->document = NULL;
}

int native_profile_check(int argc, char **argv)
{
    if (argc > 3) {
        fputs("Usage: fped --check-native-profile [FILE]\n", stderr);
        return 2;
    }
    struct native_profile profile = {0};
    if (argc == 3 && native_profile_load(&profile, argv[2]) < 0)
        return 2;
    int result = native_dpi_check_config(profile.document ? &profile.config : NULL);
    native_profile_close(&profile);
    return result ? 1 : 0;
}
