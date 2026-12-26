// SPDX-License-Identifier: GPL-2.0-or-later
#include "policy.h"
#define policy_load flowdscp_policy_load
#include "flowpolicy/policy.h"
#undef policy_load

#include <fcntl.h>
#include <json-c/json.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int load_extended(struct policy *policy, const char *contents, size_t length, bool ordered)
{
    struct json_object *validated;
#ifdef FPE_TEST_ORDERED
    policy->ordered = ordered;
    if (ordered) validated = policy_load_ordered_preview(contents, length);
    else
#else
    (void)ordered;
#endif
        validated = flowdscp_policy_load(contents, length);
    json_object_put(policy->document);
    policy->document = validated;
    policy->extended = json_object_object_get(validated, "rules");
    if (!ordered) {
        policy->compiled = policy_compile(policy->extended);
        if (!policy->compiled) {
            fputs("Cannot prepare FPE policy matcher\n", stderr);
            return -1;
        }
    }
    for (size_t i = 0; i < json_object_array_length(policy->extended); i++) {
        struct json_object *object = json_object_array_get_idx(policy->extended, i);
        struct json_object *mark = object;
#ifdef FPE_TEST_ORDERED
        if (ordered) {
            mark = NULL;
            struct json_object *enabled = json_object_object_get(object, "enabled");
            struct json_object *actions = json_object_object_get(object, "actions");
            for (size_t j = 0; (!enabled || json_object_get_boolean(enabled)) &&
                               j < json_object_array_length(actions); j++) {
                struct json_object *action = json_object_array_get_idx(actions, j);
                if (json_object_object_get_ex(action, "dscp", NULL)) {
                    mark = action;
                    break;
                }
            }
        }
#endif
        struct json_object *code = json_object_object_get(mark, "dscp");
        struct json_object *protect = json_object_object_get(mark, "preserve");
        struct json_object *retain = json_object_object_get(mark, "retain");
        struct rule *rule = &policy->rules[policy->rule_count++];
        *rule = (struct rule) {
            .name = json_object_get_string(json_object_object_get(object, "name")),
            .dscp = (unsigned int)json_object_get_int(code),
            .observe = !code,
            .retention_mode = !retain ? retention_default :
                json_object_get_boolean(retain) ? retention_on : retention_off,
            .retain_seconds = (unsigned int)json_object_get_int(json_object_object_get(mark, "retain_seconds")),
        };
        if (json_object_is_type(protect, json_type_array)) {
            for (size_t j = 0; j < json_object_array_length(protect); j++)
                rule->preserve |= UINT64_C(1) << json_object_get_int(json_object_array_get_idx(protect, j));
        } else if (protect) {
            rule->preserve = UINT64_MAX ^ UINT64_C(1);
        }
    }
    return 0;
}

void policy_configure_retention(struct policy *policy, bool enabled, unsigned int default_seconds)
{
    const unsigned int window = (default_seconds >= 1 && default_seconds <= max_retain_seconds) ?
        default_seconds : default_retain_seconds;
    policy->retention = false;
    policy->legacy_retention = false;
    for (int i = 0; i < policy->rule_count; ++i) {
        struct rule *rule = &policy->rules[i];
        rule->retain = !rule->observe && (rule->retention_mode == retention_on ||
            (rule->retention_mode == retention_default && enabled));
        if (rule->retention_mode == retention_default)
            rule->retain_seconds = window;
        policy->retention |= rule->retain;
        policy->legacy_retention |= rule->retain && !rule->retain_seconds;
    }
}

enum { max_file = 65536 };

static int load_policy(struct policy *policy, const char *path, bool ordered)
{
    char contents[max_file + 1];
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        perror(path);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        perror(path);
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "%s: policy path must be a regular file\n", path);
        close(fd);
        return -1;
    }
    FILE *file = fdopen(fd, "r");
    if (!file) {
        perror(path);
        close(fd);
        return -1;
    }
    size_t length = fread(contents, 1, sizeof(contents), file);
    int read_error = ferror(file);
    fclose(file);
    if (read_error || !length || length > max_file || memchr(contents, '\0', length)) {
        fprintf(stderr, "%s: cannot read policy or file exceeds %u bytes\n", path, max_file);
        return -1;
    }
    contents[length] = '\0';
    return load_extended(policy, contents, length, ordered);
}

int policy_load(struct policy *policy, const char *path)
{
    return load_policy(policy, path, false);
}

#ifdef FPE_TEST_ORDERED
int policy_load_test_ordered(struct policy *policy, const char *path)
{
    return load_policy(policy, path, true);
}
#endif

int policy_match_lazy(const struct policy *policy,
                      policy_read_value *read_field,
                      policy_read_value *read_pointer,
                      void *context, bool require_conclusive, const struct rule **rule)
{
    int winner = policy_compiled_winner_lazy(policy->compiled, read_field, read_pointer, context, require_conclusive);
    *rule = winner < 0 ? NULL : &policy->rules[winner];
    if (winner == policy_winner_unresolved)
        return policy_match_unresolved;
    return winner == policy_winner_error ? policy_match_error : policy_match_resolved;
}

int policy_preceding_false_lazy(const struct policy *policy, int limit,
                                policy_read_value *read_field,
                                policy_read_value *read_pointer,
                                void *context)
{
    if (limit <= 0)
        return policy_match_resolved;
    int status = policy_compiled_preceding_false_lazy(policy->compiled, (unsigned int)limit,
                                                      read_field, read_pointer, context);
    if (status == policy_winner_unresolved)
        return policy_match_unresolved;
    return status == policy_winner_error ? policy_match_error : policy_match_resolved;
}

void policy_close(struct policy *policy)
{
    free(policy->compiled);
    json_object_put(policy->document);
}
