// SPDX-License-Identifier: GPL-2.0-or-later
#include "policy.h"
#include "flowpolicy/contains.h"
#define policy_load flowdscp_policy_load
#include "flowpolicy/policy.h"
#undef policy_load

#include <json-c/json.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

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

enum { max_depth = 16, max_file = 65536 };

static const char *nonempty_string(struct json_object *value)
{
    if (!json_object_is_type(value, json_type_string))
        return NULL;
    const char *text = json_object_get_string(value);
    return *text && strlen(text) == (size_t)json_object_get_string_len(value) ? text : NULL;
}

static int append_condition(struct policy *policy, enum condition_type type, const char *value)
{
    if (policy->condition_count == max_conditions)
        return -1;
    int index = policy->condition_count++;
    policy->conditions[index] = (struct condition) {
        .type = type, .value = value, .child = -1, .next = -1,
    };
    return index;
}

static int parse_match(struct policy *policy, struct json_object *object, int depth)
{
    if (depth > max_depth || !json_object_is_type(object, json_type_object) ||
        json_object_object_length(object) != 1)
        return -1;

    const char *key = NULL;
    struct json_object *value = NULL;
    json_object_object_foreach(object, name, item) {
        key = name;
        value = item;
    }
    if (!strcmp(key, "application") || !strcmp(key, "category")) {
        const char *text = nonempty_string(value);
        return text ? append_condition(policy, key[0] == 'a' ? application_is : category_is, text) : -1;
    }
    if (!strcmp(key, "application_contains") || !strcmp(key, "category_contains")) {
        const char *text = nonempty_string(value);
        if (!text || strlen(text) > 1024)
            return -1;
        return append_condition(policy, key[0] == 'a' ? application_contains : category_contains, text);
    }
    if (!strcmp(key, "not")) {
        int index = append_condition(policy, negate, NULL);
        int child = index < 0 ? -1 : parse_match(policy, value, depth + 1);
        if (child < 0)
            return -1;
        policy->conditions[index].child = child;
        return index;
    }
    if ((strcmp(key, "all") && strcmp(key, "any")) ||
        !json_object_is_type(value, json_type_array) || !json_object_array_length(value))
        return -1;

    int index = append_condition(policy, !strcmp(key, "all") ? all_of : any_of, NULL);
    if (index < 0)
        return -1;
    int *link = &policy->conditions[index].child;
    for (size_t i = 0; i < json_object_array_length(value); i++) {
        int child = parse_match(policy, json_object_array_get_idx(value, i), depth + 1);
        if (child < 0)
            return -1;
        *link = child;
        link = &policy->conditions[child].next;
    }
    return index;
}

static int parse_rule(struct policy *policy, struct json_object *object)
{
    struct json_object *name, *dscp, *match;
    if (!json_object_is_type(object, json_type_object) || json_object_object_length(object) != 3 ||
        !json_object_object_get_ex(object, "name", &name) ||
        !json_object_object_get_ex(object, "dscp", &dscp) ||
        !json_object_object_get_ex(object, "match", &match) ||
        !json_object_is_type(dscp, json_type_int))
        return -1;
    const char *label = nonempty_string(name);
    int64_t value = json_object_get_int64(dscp);
    if (!label || value < 0 || value > 63)
        return -1;
    for (int i = 0; i < policy->rule_count; ++i)
        if (!strcmp(policy->rules[i].name, label))
            return -1;
    int root = parse_match(policy, match, 1);
    if (root < 0)
        return -1;
    policy->rules[policy->rule_count++] = (struct rule) {
        .name = label, .dscp = (unsigned int)value, .match = root,
    };
    return 0;
}

static int load_policy(struct policy *policy, const char *path, bool ordered)
{
    char contents[max_file + 1];
    FILE *file = fopen(path, "r");
    if (!file) {
        perror(path);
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
    if (ordered)
        return load_extended(policy, contents, length, true);
    struct json_tokener *parser = json_tokener_new_ex(2 * max_depth + 6);
    if (!parser)
        return -1;
    json_tokener_set_flags(parser, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
    policy->document = json_tokener_parse_ex(parser, contents, (int)length);
    int valid = json_tokener_get_error(parser) == json_tokener_success &&
                json_tokener_get_parse_end(parser) == length;
    json_tokener_free(parser);

    if (valid && json_object_object_get_ex(policy->document, "version", NULL))
        return load_extended(policy, contents, length, false);
    struct json_object *rules;
    if (!valid || !json_object_is_type(policy->document, json_type_object) ||
        json_object_object_length(policy->document) != 1 ||
        !json_object_object_get_ex(policy->document, "rules", &rules) ||
        !json_object_is_type(rules, json_type_array) || json_object_array_length(rules) > max_rules) {
        fprintf(stderr, "%s: expected a JSON policy with up to %u rules\n", path, max_rules);
        return -1;
    }
    for (size_t i = 0; i < json_object_array_length(rules); i++) {
        if (parse_rule(policy, json_object_array_get_idx(rules, i))) {
            fprintf(stderr, "%s: invalid or duplicate rule at position %zu\n", path, i + 1);
            return -1;
        }
    }
    return 0;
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

enum truth { no_match, does_match, unknown };

static enum truth evaluate(const struct policy *policy, int index, const char *application,
                           const char *category)
{
    const struct condition *node = &policy->conditions[index];
    if (node->type == application_is || node->type == category_is) {
        const char *field = node->type == application_is ? application : category;
        return !field ? unknown : !strcasecmp(field, node->value) ? does_match : no_match;
    }
    if (node->type == application_contains || node->type == category_contains) {
        const char *field = node->type == application_contains ? application : category;
        return !field || !*field ? unknown : text_contains(field, node->value) ? does_match : no_match;
    }
    if (node->type == negate) {
        enum truth result = evaluate(policy, node->child, application, category);
        return result == unknown ? unknown : result == does_match ? no_match : does_match;
    }
    bool all = node->type == all_of;
    enum truth result = all ? does_match : no_match;
    for (int child = node->child; child != -1; child = policy->conditions[child].next) {
        enum truth item = evaluate(policy, child, application, category);
        if (item == (all ? no_match : does_match))
            return item;
        if (item == unknown)
            result = unknown;
    }
    return result;
}

const struct rule *policy_match(const struct policy *policy, const char *application,
                                const char *category, struct json_object *flow)
{
    if (policy->extended) {
        int winner = policy->compiled ? policy_compiled_winner(policy->compiled, flow) :
            policy_winner(policy->extended, flow);
        return winner < 0 ? NULL : &policy->rules[winner];
    }
    for (int i = 0; i < policy->rule_count; ++i)
        if (evaluate(policy, policy->rules[i].match, application, category) == does_match)
            return &policy->rules[i];
    return NULL;
}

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
