// Compile with src/flowpolicy/policy.c and json-c. See fpe/design/ordered-policy-preview.md.
#include "policy.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static Json *load(const char *path, size_t limit, Json *(*parser)(const char *, size_t))
{
    FILE *file = fopen(path, "rb");
    char *text = malloc(limit + 2);
    if (!file || !text) {
        perror(path);
        exit(1);
    }
    size_t length = fread(text, 1, limit + 1, file);
    if (ferror(file)) {
        perror(path);
        exit(1);
    }
    fclose(file);
    text[length] = 0;
    Json *document = parser(text, length);
    free(text);
    return document;
}

static Json *read_flow(const char *text, size_t length)
{
    return policy_parse_json(text, length, INPUT_LIMIT);
}

int main(int argc, char **argv)
{
    int migrate = argc > 1 && !strcmp(argv[1], "migrate");
    int ordered = argc > 1 && !strcmp(argv[1], "ordered");
    int legacy = argc > 1 && !strcmp(argv[1], "legacy");
    if ((migrate && argc != 3) || ((ordered || legacy) && argc != 4) ||
        (!migrate && !ordered && !legacy)) {
        fputs("Usage: ordered-replay migrate POLICY | (ordered|legacy) POLICY FLOW\n", stderr);
        return 2;
    }
    Json *policy = load(argv[2], POLICY_LIMIT, ordered ? policy_load_ordered_preview : policy_load);
    Json *result;
    if (migrate) {
        policy_migrate_ordered_preview(policy);
        result = json_object_get(policy);
    } else {
        Json *rules = json_object_object_get(policy, "rules");
        Json *flow = load(argv[3], INPUT_LIMIT, read_flow);
        result = ordered ? policy_evaluate_ordered_preview(rules, flow) : policy_evaluate(rules, flow);
        json_object_put(flow);
    }
    const char *output = json_object_to_json_string_ext(result, JSON_C_TO_STRING_PLAIN);
    if (migrate && strlen(output) > POLICY_LIMIT) {
        fputs("Migrated policy exceeds the preview policy size limit\n", stderr);
        json_object_put(result);
        json_object_put(policy);
        return 2;
    }
    puts(output);
    json_object_put(result);
    json_object_put(policy);
    return 0;
}
