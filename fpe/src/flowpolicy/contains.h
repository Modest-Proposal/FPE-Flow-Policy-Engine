// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_CONTAINS_H
#define FPE_CONTAINS_H

#include <string.h>
#include <strings.h>

static inline int text_contains(const char *text, const char *needle)
{
    size_t length = strlen(needle);
    for (; *text; text++)
        if (!strncasecmp(text, needle, length))
            return 1;
    return 0;
}

#endif
