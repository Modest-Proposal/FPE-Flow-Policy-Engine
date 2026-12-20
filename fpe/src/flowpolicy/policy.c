// SPDX-License-Identifier: GPL-2.0-or-later
// Shared policy semantics for preview and live enforcement.
#include "policy.h"
#include "contains.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <json-c/json.h>
#include <json-c/json_pointer.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>


enum { RULE_LIMIT = 64, TEST_LIMIT = 32, TAG_LIMIT = 8, TAG_LENGTH = 32, ACTION_LIMIT = 16 };

static void fail(const char *message)
{
    fprintf(stderr, "flowdscp-preview: %s\n", message);
    exit(2);
}

static Json *field(Json *obj, const char *name)
{
    return json_object_object_get(obj, name);
}

static int type(Json *obj, enum json_type expected)
{
    return json_object_is_type(obj, expected);
}

static const char *string(Json *obj)
{
    if (!type(obj, json_type_string)) return NULL;
    const char *s = json_object_get_string(obj);
    return strlen(s) == (size_t)json_object_get_string_len(obj) ? s : NULL;
}

Json *policy_parse_json(const char *s, size_t n, size_t limit)
{
    if (!n || n > limit || memchr(s, 0, n)) fail("invalid JSON input length");
    struct json_tokener *tok = json_tokener_new_ex(48);
    if (!tok) fail("out of memory");
    json_tokener_set_flags(tok, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
    Json *v = json_tokener_parse_ex(tok, s, (int)n + 1);
    if (json_tokener_get_error(tok) != json_tokener_success || !type(v, json_type_object))
        fail("expected a complete JSON object");
    json_tokener_free(tok);
    return v;
}

static size_t count(Json *array)
{
    return json_object_array_length(array);
}

static Json *item(Json *array, size_t i)
{
    return json_object_array_get_idx(array, i);
}

static int eq(const char *a, const char *b) { return a && strcmp(a, b) == 0; }

bool policy_parse_cidr(const char *text, int *family_out, uint8_t addr_out[16], uint8_t *prefix_out)
{
    if (!text) return false;
    const char *slash = strchr(text, '/');
    if (!slash || slash == text || strchr(slash + 1, '/')) return false;
    size_t addr_len = (size_t)(slash - text);
    if (addr_len >= INET6_ADDRSTRLEN) return false;
    char addr_buf[INET6_ADDRSTRLEN];
    memcpy(addr_buf, text, addr_len);
    addr_buf[addr_len] = '\0';

    const char *plen = slash + 1;
    if (!*plen || strlen(plen) > 3) return false;
    if (plen[0] == '0' && plen[1] != '\0') return false;
    unsigned prefix = 0;
    for (const char *p = plen; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        prefix = prefix * 10u + (unsigned)(*p - '0');
    }

    int family = strchr(addr_buf, ':') ? 6 : 4;
    int af = family == 6 ? AF_INET6 : AF_INET;
    unsigned max_prefix = family == 6 ? 128u : 32u;
    if (prefix > max_prefix) return false;

    uint8_t bytes[16] = {0};
    if (inet_pton(af, addr_buf, bytes) != 1) return false;
    if (family_out) *family_out = family;
    if (addr_out) memcpy(addr_out, bytes, 16);
    if (prefix_out) *prefix_out = (uint8_t)prefix;
    return true;
}

static int cidr_match_bytes(const uint8_t net[16], const uint8_t ip[16], uint8_t prefix)
{
    unsigned full = prefix / 8u;
    unsigned rem = prefix % 8u;
    if (full && memcmp(net, ip, full) != 0) return 0;
    if (rem) {
        uint8_t mask = (uint8_t)(0xffu << (8u - rem));
        if (((net[full] ^ ip[full]) & mask) != 0) return 0;
    }
    return 1;
}
static int number(Json *v) { return type(v, json_type_int) || type(v, json_type_double); }
static int codepoint(Json *v)
{
    return type(v, json_type_int) && json_object_get_int64(v) >= 0 && json_object_get_uint64(v) < 64;
}

static void known_keys(Json *obj, const char *const *keys)
{
    if (!type(obj, json_type_object)) fail("expected an object in the policy");
    json_object_object_foreach(obj, key, unused) {
        (void)unused;
        size_t i = 0;
        while (keys[i] && !eq(key, keys[i])) i++;
        if (!keys[i]) fail("unrecognized policy property");
    }
}

static void validate_test(Json *test, unsigned depth, unsigned *remaining)
{
    if (!*remaining) fail("expected up to 32 conditions and groups per rule");
    --*remaining;
    if (!type(test,json_type_object)) fail("expected a condition object");
    Json *group;
    int is_group = json_object_object_get_ex(test,"group",&group);
    if (is_group) known_keys(test,(const char *[]){"group","join",NULL});
    else known_keys(test, (const char *[]){"path", "op", "value", "negate", "join", NULL});
    const char *join = string(field(test,"join"));
    if (field(test,"join") && !eq(join,"and") && !eq(join,"or") && !eq(join,"not") && !eq(join,"or_not"))
        fail("join must be and, or, not, or or_not");
    if (is_group) {
        if (depth >= 15 || !type(group,json_type_array) || !count(group))
            fail("expected a nonempty group within the nesting limit");
        for (size_t i = 0; i < count(group); i++) validate_test(item(group,i),depth+1,remaining);
        return;
    }
    Json *negate;
    if (json_object_object_get_ex(test, "negate", &negate) && !type(negate, json_type_boolean)) fail("negate must be Boolean");
    const char *path = string(field(test, "path")), *op = string(field(test, "op"));
    if (!path || *path != '/' || strlen(path) > 1024) fail("expected a JSON Pointer field path");
    for (const char *p = path; *p; p++)
        if (*p == '~' && p[1] != '0' && p[1] != '1') fail("invalid escape in field path");
    Json *value;
    int present = json_object_object_get_ex(test, "value", &value);
    if (eq(op, "exists") && !present) return;
    if (!present) fail("comparison needs a value");
    if (eq(op, "eq") || (eq(op, "ieq") && string(value))) return;
    if (eq(op, "contains")) {
        const char *needle = string(value);
        if (needle && *needle && strlen(needle) <= 1024) return;
        fail("contains requires nonempty text up to 1024 bytes");
    }
    if (eq(op, "glob") || eq(op, "dns_glob")) {
        size_t n = type(value, json_type_array) ? count(value) : 1;
        if (!n || n > TEST_LIMIT) fail("expected 1 to 32 wildcard patterns");
        for (size_t j = 0; j < n; j++) {
            const char *pat = string(type(value, json_type_array) ? item(value, j) : value);
            if (!pat || !*pat || strlen(pat) > 255) fail("invalid wildcard pattern");
        }
        return;
    }
    if (eq(op, "cidr")) {
        const char *cidr = string(value);
        if (cidr && policy_parse_cidr(cidr, NULL, NULL, NULL)) return;
        fail("cidr requires a valid IPv4 or IPv6 CIDR string");
    }
    if ((eq(op, "ge") || eq(op, "le") || eq(op, "gt") || eq(op, "lt")) && number(value)) return;
    fail("invalid operator or comparison value");
}

static int identifier(const char *value, size_t limit)
{
    return value && *value && strlen(value) <= limit &&
        strspn(value, "abcdefghijklmnopqrstuvwxyz0123456789-_") == strlen(value);
}

static void validate_tags(Json *tags)
{
    if (!type(tags, json_type_array) || count(tags) > TAG_LIMIT)
        fail("expected up to 8 rule tags");
    for (size_t i = 0; i < count(tags); i++) {
        const char *tag = string(item(tags, i));
        if (!identifier(tag, TAG_LENGTH))
            fail("invalid rule tag: use 1 to 32 lowercase letters, digits, hyphens or underscores");
        for (size_t j = 0; j < i; j++)
            if (eq(tag, string(item(tags, j)))) fail("duplicate rule tag");
    }
}

static void validate_mark(Json *owner, int allow_observe)
{
    Json *dscp, *retain = NULL, *retain_seconds, *preserve;
    if (!json_object_object_get_ex(owner, "dscp", &dscp) || (dscp ? !codepoint(dscp) : !allow_observe))
        fail("invalid DSCP");
    if (json_object_object_get_ex(owner, "retain", &retain) &&
        (!type(retain, json_type_boolean) || (json_object_get_boolean(retain) && !dscp)))
        fail("retain requires a Boolean and a marking action");
    if (json_object_object_get_ex(owner, "retain_seconds", &retain_seconds) &&
        (!json_object_get_boolean(retain) || !type(retain_seconds, json_type_int) ||
         json_object_get_int64(retain_seconds) < 1 ||
         json_object_get_uint64(retain_seconds) > FPE_MAX_RETAIN_SECONDS))
        fail("retain_seconds requires retention and an integer from 1 to 3600");
    if (json_object_object_get_ex(owner, "preserve", &preserve)) {
        if (type(preserve, json_type_array)) {
            for (size_t j = 0; j < count(preserve); j++)
                if (!codepoint(item(preserve, j))) fail("invalid protected DSCP");
        } else if (!eq(string(preserve), "nonzero")) fail("preserve must be nonzero or a codepoint list");
    }
}

static void validate_actions(Json *rule)
{
    Json *actions = field(rule, "actions"), *enabled;
    if (!identifier(string(field(rule, "id")), 48)) fail("expected a stable rule ID");
    if (json_object_object_get_ex(rule, "enabled", &enabled) && !type(enabled, json_type_boolean))
        fail("enabled must be Boolean");
    if (!type(actions, json_type_array) || !count(actions) || count(actions) > ACTION_LIMIT)
        fail("expected 1 to 16 actions per rule");
    int marking = 0;
    for (size_t i = 0; i < count(actions); i++) {
        Json *a = item(actions, i);
        const char *kind = type(a, json_type_object) ? string(field(a, "type")) : NULL;
        if (eq(kind, "mark")) {
            known_keys(a, (const char *const[]){"type", "dscp", "preserve", "retain", "retain_seconds", NULL});
            validate_mark(a, 0);
            marking++;
        } else if (eq(kind, "stop") || eq(kind, "count")) {
            known_keys(a, (const char *const[]){"type", NULL});
            marking += eq(kind, "stop");
        } else if (eq(kind, "tag")) {
            known_keys(a, (const char *const[]){"type", "value", NULL});
            if (!identifier(string(field(a, "value")), TAG_LENGTH)) fail("invalid flow tag");
        } else fail("unsupported ordered action");
    }
    if (marking > 1) fail("each rule has at most one mark or stop action");
}

static void validate(Json *policy, int ordered)
{
    known_keys(policy, (const char *[]){"version", "rules", NULL});
    Json *rules = field(policy, "rules"), *version = field(policy, "version");
    if (!type(version, json_type_int) || json_object_get_int64(version) != (ordered ? 3 : 2) ||
        !type(rules, json_type_array) || count(rules) > RULE_LIMIT)
        fail(ordered ? "expected a v3 preview policy with up to 64 rules" : "expected a v2 policy with up to 64 rules");
    const int prioritized = ordered || (count(rules) && json_object_object_get_ex(item(rules, 0), "priority", NULL));
    for (size_t i = 0; i < count(rules); i++) {
        Json *r = item(rules, i), *priority, *tags;
        known_keys(r, ordered ?
            (const char *const[]){"id", "enabled", "name", "match", "when", "priority", "tags", "actions", NULL} :
            (const char *const[]){"name", "match", "when", "dscp", "preserve", "retain",
                                 "retain_seconds", "priority", "tags", NULL});
        if (json_object_object_get_ex(r, "tags", &tags)) validate_tags(tags);
        const char *name = string(field(r, "name")), *mode = string(field(r, "match"));
        if (!name || !*name || strlen(name) > 128) fail("invalid rule name");
        const int has_priority = json_object_object_get_ex(r, "priority", &priority);
        if (has_priority != prioritized || (has_priority &&
            (!type(priority, json_type_int) || json_object_get_int64(priority) < 1 ||
             json_object_get_int64(priority) > 999999)))
            fail("all rules must have an integer priority from 1 to 999999");
        for (size_t j = 0; j < i; j++) {
            Json *earlier = item(rules, j);
            if (ordered && eq(string(field(r, "id")), string(field(earlier, "id"))))
                fail("duplicate stable rule ID");
            if (eq(name, string(field(earlier, "name")))) fail("duplicate rule name");
            if (has_priority && json_object_get_int(priority) == json_object_get_int(field(earlier, "priority")))
                fail("duplicate rule priority");
        }
        if (!eq(mode, "all") && !eq(mode, "any")) fail("match must be all or any");
        if (ordered) validate_actions(r);
        else validate_mark(r, 1);
        Json *tests = field(r, "when");
        if (!type(tests, json_type_array) || !count(tests) || count(tests) > TEST_LIMIT) fail("expected 1 to 32 tests per rule");
        unsigned remaining = TEST_LIMIT;
        for (size_t j = 0; j < count(tests); j++) validate_test(item(tests,j),0,&remaining);
    }
}

// Only '*' is special. DNS matching applies the glob separately to each label.
static int glob(const char *p, size_t pn, const char *s, size_t sn)
{
    size_t i = 0, j = 0, star = SIZE_MAX, retry = 0;
    while (j < sn) {
        if (i < pn && p[i] == '*') { star = i++; retry = j; }
        else if (i < pn && tolower((unsigned char)p[i]) == tolower((unsigned char)s[j])) { i++; j++; }
        else if (star != SIZE_MAX) { i = star + 1; j = ++retry; }
        else return 0;
    }
    while (i < pn && p[i] == '*') i++;
    return i == pn;
}

static int dns_glob(const char *pattern, const char *host)
{
    for (;;) {
        size_t pn = strcspn(pattern, "."), hn = strcspn(host, ".");
        if (!pn || !hn || !glob(pattern, pn, host, hn)) return 0;
        pattern += pn; host += hn;
        if (*pattern) pattern++;
        if (*host) host++;
        if (!*pattern || !*host) return !*pattern && !*host;
    }
}

/* The tokener retains parsed doubles' original spelling in json-c's
 * new_double_s userdata. FPE does not install custom double serializers.
 * Keep the previous decimal conversion without touching the object's
 * serialization buffer, or narrowing an integer through double. */
static long double decimal_value(Json *value)
{
    if (type(value, json_type_int)) {
        const int64_t signed_value = json_object_get_int64(value);
        return signed_value < 0 ? (long double)signed_value : (long double)json_object_get_uint64(value);
    }

    const char *original = json_object_get_userdata(value);
    if (original)
        return strtold(original, NULL);

    char text[32];
    snprintf(text, sizeof(text), "%.17g", json_object_get_double(value));
    return strtold(text, NULL);
}

static int compare_cidr(Json *actual, int family, const uint8_t net[16], uint8_t prefix)
{
    const char *s = string(actual);
    if (!s) return -1;
    uint8_t ip[16];
    if (inet_pton(family == 6 ? AF_INET6 : AF_INET, s, ip) != 1) return 0;
    return cidr_match_bytes(net, ip, prefix);
}

static int compare_value(Json *test, Json *actual)
{
    const char *op = string(field(test, "op"));
    Json *value = field(test, "value");
    if (eq(op, "exists")) return 1;
    if (eq(op, "eq")) return json_object_equal(actual, value);
    if (eq(op, "ieq")) return string(actual) ? !strcasecmp(string(actual), string(value)) : -1;
    if (eq(op, "contains")) {
        const char *text = string(actual);
        return text ? text_contains(text, string(value)) : -1;
    }
    if (eq(op, "glob") || eq(op, "dns_glob")) {
        const char *s = string(actual);
        if (!s || strlen(s) > 8192 || (eq(op, "dns_glob") && !*s)) return -1;
        size_t n = type(value, json_type_array) ? count(value) : 1;
        for (size_t i = 0; i < n; i++) {
            const char *pat = string(type(value, json_type_array) ? item(value, i) : value);
            if (eq(op, "glob") ? glob(pat, strlen(pat), s, strlen(s)) : dns_glob(pat, s)) return 1;
        }
        return 0;
    }
    if (eq(op, "cidr")) {
        int fam = 0;
        uint8_t net[16];
        uint8_t prefix = 0;
        if (!policy_parse_cidr(string(value), &fam, net, &prefix)) return -1;
        return compare_cidr(actual, fam, net, prefix);
    }
    if (!number(actual)) return -1;
    // Preserve uint64 counter precision for integer-to-integer comparisons.
    int cmp;
    if (type(actual, json_type_int) && type(value, json_type_int)) {
        int64_t a = json_object_get_int64(actual), b = json_object_get_int64(value);
        if (a < 0 || b < 0) cmp = (a > b) - (a < b);
        else {
            uint64_t x = json_object_get_uint64(actual), y = json_object_get_uint64(value);
            cmp = (x > y) - (x < y);
        }
    } else {
        long double x = decimal_value(actual), y = decimal_value(value);
        cmp = (x > y) - (x < y);
    }
    return eq(op, "ge") ? cmp >= 0 : eq(op, "le") ? cmp <= 0 : eq(op, "gt") ? cmp > 0 : cmp < 0;
}

enum MatchState { UNKNOWN = -1, NO_MATCH, MATCH };
static int is_negated(Json *test)
{
    const char *join = string(field(test,"join"));
    return eq(join,"not") || eq(join,"or_not") || (!join && json_object_get_boolean(field(test,"negate")));
}

static int compare_field(Json *test, Json *flow)
{
    Json *actual = NULL;
    const char *op = string(field(test,"op"));
    if (json_pointer_get(flow,string(field(test,"path")),&actual) < 0)
        return eq(op,"exists") ? NO_MATCH : UNKNOWN;
    if (is_negated(test) && !actual && field(test,"value")) return UNKNOWN;
    return compare_value(test,actual);
}

static int match_and(int left, int right)
{
    if (left == NO_MATCH || right == NO_MATCH) return NO_MATCH;
    return left == UNKNOWN || right == UNKNOWN ? UNKNOWN : MATCH;
}

static int match_or(int left, int right)
{
    if (left == MATCH || right == MATCH) return MATCH;
    return left == UNKNOWN || right == UNKNOWN ? UNKNOWN : NO_MATCH;
}

static int expression(Json *tests, int use_or, Json *flow, Json *indices, Json *trace)
{
    int result = NO_MATCH, conjunction = MATCH;
    for (size_t i = 0; i < count(tests); i++) {
        Json *test = item(tests,i), *group = field(test,"group"), *children = NULL;
        const char *join = string(field(test,"join"));
        if (i && (join ? (eq(join,"or") || eq(join,"or_not")) : use_or)) {
            result = match_or(result,conjunction);
            conjunction = MATCH;
        }
        if (trace && group) children = json_object_new_array();
        int state = group ? expression(group,0,flow,NULL,children) : compare_field(test,flow);
        if (state != UNKNOWN && is_negated(test)) state = !state;
        if (indices && state == MATCH) json_object_array_add(indices,json_object_new_int((int)i));
        if (trace) {
            Json *entry = json_object_new_object();
            json_object_object_add(entry,"state",json_object_new_int(state));
            if (children) json_object_object_add(entry,"children",children);
            json_object_array_add(trace,entry);
        }
        conjunction = match_and(conjunction,state);
    }
    return match_or(result,conjunction);
}

static const char *action(Json *winner, Json *flow)
{
    if (!winner) return "no_match";
    if (!field(winner, "dscp")) return "observe";
    Json *protect = field(winner, "preserve");
    if (!protect || (type(protect, json_type_array) && !count(protect))) return "would_mark";
    const char *status = string(field(flow, "mark_status"));
    if (eq(status, "unmarked")) return "would_mark";
    Json *stored = field(flow, "stored_dscp");
    if (!eq(status, "valid") || !codepoint(stored)) return "unknown_current_class";
    if (eq(string(protect), "nonzero") && json_object_get_int(stored)) return "preserve";
    if (type(protect, json_type_array))
        for (size_t j = 0; j < count(protect); j++)
            if (json_object_get_int(stored) == json_object_get_int(item(protect, j))) return "preserve";
    return "would_mark";
}

static int rule_matches(Json *rule, Json *flow, Json *indices)
{
    return expression(field(rule,"when"),eq(string(field(rule,"match")),"any"),flow,indices,NULL) == MATCH;
}

Json *policy_inspect(Json *rules, size_t index, Json *flow)
{
    Json *rule = item(rules,index), *out = json_object_new_object(), *trace = json_object_new_array();
    int state = expression(field(rule,"when"),eq(string(field(rule,"match")),"any"),flow,NULL,trace);
    int winner = state == MATCH ? policy_winner(rules,flow) : -1;
    json_object_object_add(out,"state",json_object_new_int(state));
    json_object_object_add(out,"checks",trace);
    if (winner >= 0) {
        Json *first = item(rules,(size_t)winner);
        json_object_object_add(out,"winner",json_object_get(field(first,"name")));
        json_object_object_add(out,"action",json_object_new_string(action(first,flow)));
    }
    return out;
}

int policy_winner(Json *rules, Json *flow)
{
    for (size_t i = 0; i < count(rules); i++)
        if (rule_matches(item(rules,i), flow, NULL)) return (int)i;
    return -1;
}

enum { INDEXED_FIELDS = 64, NO_FIELD = INDEXED_FIELDS };

struct indexed_test {
    Json *source, *value;
    unsigned int field, end;
    bool group, disjunction, negate, exists, equals;
    uint8_t family, prefix, net[16];
};

struct indexed_rule {
    unsigned int tests;
    struct indexed_test conditions[TEST_LIMIT];
};

struct policy_plan {
    Json *source;
    const char *fields[INDEXED_FIELDS];
    unsigned int field_count, rule_count;
    struct indexed_rule rules[];
};

static unsigned int field_index(struct policy_plan *index, const char *key)
{
    for (unsigned int i = 0; i < index->field_count; i++)
        if (eq(index->fields[i], key))
            return i;
    if (index->field_count == INDEXED_FIELDS)
        return NO_FIELD;
    index->fields[index->field_count] = key;
    return index->field_count++;
}

static void index_expression(struct policy_plan *index, struct indexed_rule *rule,
                             Json *when, bool any)
{
    for (size_t i = 0; i < count(when); i++) {
        Json *source = item(when, i), *group = field(source, "group");
        const char *join = string(field(source, "join"));
        struct indexed_test *test = &rule->conditions[rule->tests++];
        *test = (struct indexed_test) {
            .source = source, .field = NO_FIELD, .group = group != NULL,
            .disjunction = i && (join ? (eq(join, "or") || eq(join, "or_not")) : any),
            .negate = is_negated(source),
        };
        if (group) {
            index_expression(index, rule, group, false);
        } else {
            const char *path = string(field(source, "path")), *op = string(field(source, "op"));
            test->exists = eq(op, "exists");
            test->equals = eq(op, "eq");
            test->value = field(source, "value");
            if (eq(op, "cidr")) {
                int family;
                if (policy_parse_cidr(string(test->value), &family, test->net, &test->prefix))
                    test->family = family;
            }
            if (path && path[1] && !strpbrk(path + 1, "~/")) {
                test->field = field_index(index, path + 1);
            }
        }
        test->end = rule->tests;
    }
}

struct policy_plan *policy_compile(Json *rules)
{
    struct policy_plan *index = calloc(1, sizeof(*index) + count(rules) * sizeof(index->rules[0]));
    if (!index)
        return NULL;
    index->source = rules;
    index->rule_count = (unsigned)count(rules);
    for (unsigned int i = 0; i < index->rule_count; i++) {
        Json *source = item(rules, i);
        struct indexed_rule *rule = &index->rules[i];
        index_expression(index, rule, field(source, "when"), eq(string(field(source, "match")), "any"));
    }
    return index;
}

struct indexed_fields {
    Json *flow, *values[INDEXED_FIELDS];
    uint64_t known, present, unavailable;
    const char *const *keys;
    policy_read_value *read_field;
    policy_read_value *read_pointer;
    void *context;
    bool failed, require_conclusive;
};

static int indexed_compare(const struct indexed_test *test, int present, Json *actual)
{
    if (present == policy_value_unavailable)
        return UNKNOWN;
    if (!present)
        return test->exists ? NO_MATCH : UNKNOWN;
    if (test->exists)
        return MATCH;
    if (test->negate && !actual && test->value)
        return UNKNOWN;
    if (test->family)
        return compare_cidr(actual, test->family, test->net, test->prefix);
    return test->equals ? json_object_equal(actual, test->value) : compare_value(test->source, actual);
}

static int indexed_leaf(const struct indexed_test *test, struct indexed_fields *fields)
{
    if (test->field == NO_FIELD) {
        if (fields->read_pointer && !fields->flow) {
            Json *actual = NULL;
            const int present = fields->read_pointer(fields->context, string(field(test->source, "path")), &actual);
            if (present != policy_pointer_fallback) {
                if (present < 0) {
                    fields->failed = true;
                    return UNKNOWN;
                }
                return indexed_compare(test, present, actual);
            }
        }
        if (!fields->flow && fields->read_field(fields->context, NULL, &fields->flow) < 0) {
            fields->failed = true;
            return UNKNOWN;
        }
        Json *actual = NULL;
        int present = json_pointer_get(fields->flow, string(field(test->source, "path")), &actual) == 0;
        return indexed_compare(test, present, actual);
    }
    const unsigned int key = test->field;
    const uint64_t bit = UINT64_C(1) << key;
    if (!(fields->known & bit)) {
        fields->known |= bit;
        int present = fields->flow ?
            json_object_object_get_ex(fields->flow, fields->keys[key], &fields->values[key]) :
            fields->read_field(fields->context, fields->keys[key], &fields->values[key]);
        if (present < 0) {
            fields->failed = true;
            return UNKNOWN;
        }
        if (present == policy_value_unavailable)
            fields->unavailable |= bit;
        else if (present)
            fields->present |= bit;
    }
    if (fields->unavailable & bit)
        return UNKNOWN;
    return indexed_compare(test, (fields->present & bit) != 0, fields->values[key]);
}

static int indexed_expression(const struct indexed_test *tests, unsigned int start, unsigned int end,
                              struct indexed_fields *fields)
{
    int result = NO_MATCH, conjunction = MATCH;
    for (unsigned int i = start; i < end; i = tests[i].end) {
        const struct indexed_test *test = &tests[i];
        if (test->disjunction) {
            result = match_or(result, conjunction);
            if (result == MATCH)
                return MATCH;
            conjunction = MATCH;
        }
        if (conjunction == NO_MATCH)
            continue;
        int state = test->group ? indexed_expression(tests, i + 1, test->end, fields) :
            indexed_leaf(test, fields);
        if (fields->failed)
            return UNKNOWN;
        if (state != UNKNOWN && test->negate)
            state = !state;
        conjunction = match_and(conjunction, state);
    }
    return match_or(result, conjunction);
}

static int indexed_winner(const struct policy_plan *plan, struct indexed_fields *fields)
{
    for (unsigned int i = 0; i < plan->rule_count; i++) {
        const struct indexed_rule *rule = &plan->rules[i];
        int match = indexed_expression(rule->conditions, 0, rule->tests, fields);
        if (fields->failed)
            return policy_winner_error;
        if (match == MATCH)
            return (int)i;
        if (fields->require_conclusive && match == UNKNOWN)
            return policy_winner_unresolved;
    }
    return policy_winner_none;
}

int policy_compiled_winner(const struct policy_plan *plan, Json *flow)
{
    if (!type(flow, json_type_object))
        return policy_winner(plan->source, flow);
    struct indexed_fields fields = { .flow = flow, .keys = plan->fields };
    return indexed_winner(plan, &fields);
}

int policy_compiled_winner_lazy(const struct policy_plan *plan,
                               policy_read_value *read_field,
                               policy_read_value *read_pointer,
                               void *context, bool require_conclusive)
{
    struct indexed_fields fields = {
        .keys = plan->fields, .read_field = read_field, .read_pointer = read_pointer, .context = context,
        .require_conclusive = require_conclusive,
    };
    return indexed_winner(plan, &fields);
}

int policy_compiled_preceding_false_lazy(const struct policy_plan *plan, unsigned int limit,
                                         policy_read_value *read_field,
                                         policy_read_value *read_pointer,
                                         void *context)
{
    struct indexed_fields fields = {
        .keys = plan->fields, .read_field = read_field, .read_pointer = read_pointer, .context = context,
        .require_conclusive = true,
    };
    for (unsigned int i = 0; i < limit && i < plan->rule_count; i++) {
        const struct indexed_rule *rule = &plan->rules[i];
        int match = indexed_expression(rule->conditions, 0, rule->tests, &fields);
        if (fields.failed)
            return policy_winner_error;
        if (match != NO_MATCH)
            return policy_winner_unresolved;
    }
    return policy_winner_none;
}

static int compare_priority(const void *a, const void *b)
{
    Json *left = *(Json *const *)a;
    Json *right = *(Json *const *)b;
    return json_object_get_int(field(left, "priority")) - json_object_get_int(field(right, "priority"));
}

Json *policy_load(const char *s, size_t n)
{
    Json *p = policy_parse_json(s,n,POLICY_LIMIT);
    validate(p, 0);
    Json *rules = field(p, "rules");
    if (count(rules) && json_object_object_get_ex(item(rules, 0), "priority", NULL))
        json_object_array_sort(rules, compare_priority);
    return p;
}

Json *policy_evaluate(Json *rules, Json *flow)
{
    if (!type(flow, json_type_object)) fail("invalid flow record");
    Json *out = json_object_new_object(), *hits = json_object_new_array(), *winner = NULL;
    for (size_t i = 0; i < count(rules); i++) {
        Json *r = item(rules,i), *evidence = json_object_new_array();
        if (rule_matches(r, flow, evidence)) {
            if (!winner) winner = r;
            Json *hit = json_object_new_object();
            json_object_object_add(hit, "name", json_object_get(field(r, "name")));
            json_object_object_add(hit, "conditions", evidence);
            json_object_array_add(hits, hit);
        } else json_object_put(evidence);
    }
    json_object_object_add(out, "digest", json_object_get(field(flow, "digest")));
    json_object_object_add(out, "matched", hits);
    json_object_object_add(out, "winner", json_object_get(field(winner, "name")));
    json_object_object_add(out, "dscp", json_object_get(field(winner, "dscp")));
    json_object_object_add(out, "action", json_object_new_string(action(winner, flow)));
    return out;
}


Json *policy_load_ordered_preview(const char *s, size_t n)
{
    Json *policy = policy_parse_json(s, n, POLICY_LIMIT);
    validate(policy, 1);
    json_object_array_sort(field(policy, "rules"), compare_priority);
    return policy;
}

void policy_migrate_ordered_preview(Json *v2)
{
    Json *rules = field(v2, "rules");
    for (size_t i = 0; i < count(rules); i++) {
        Json *rule = item(rules, i), *actions = json_object_new_array(), *mark = json_object_new_object();
        const char *const keys[] = {"dscp", "preserve", "retain", "retain_seconds", NULL};
        int marks = field(rule, "dscp") != NULL;
        json_object_object_add(mark, "type", json_object_new_string(marks ? "mark" : "stop"));
        for (const char *const *key = keys; *key; key++) {
            Json *value;
            if (marks && json_object_object_get_ex(rule, *key, &value))
                json_object_object_add(mark, *key, json_object_get(value));
            json_object_object_del(rule, *key);
        }
        char id[24];
        snprintf(id, sizeof(id), "rule-%03u", (unsigned)i + 1);
        json_object_object_add(rule, "id", json_object_new_string(id));
        if (!field(rule, "priority"))
            json_object_object_add(rule, "priority", json_object_new_int(((int)i + 1) * 100));
        json_object_array_add(actions, mark);
        json_object_object_add(rule, "actions", actions);
    }
    json_object_object_add(v2, "version", json_object_new_int(3));
    validate(v2, 1);
}

static int preview_add_once(Json *values, Json *value)
{
    const char *text = string(value);
    for (size_t i = 0; i < count(values); i++)
        if (eq(text, string(item(values, i)))) return 0;
    json_object_array_add(values, json_object_get(value));
    return 1;
}

Json *policy_evaluate_ordered_preview(Json *rules, Json *flow)
{
    const char *classification = string(field(flow, "classification"));
    const int available = eq(classification, "detected") || eq(classification, "detection-update") ||
        eq(classification, "not-detected");
    Json *out = json_object_new_object(), *matches = json_object_new_array(), *tags = json_object_new_array(),
         *counts = json_object_new_array(), *marking = json_object_new_object();
    Json *winner = NULL, *requested = NULL, *effective = NULL;
    const char *outcome = "no_match";
    int unknown = 0;
    for (size_t i = 0; available && i < count(rules); i++) {
        Json *r = item(rules, i), *enabled = field(r, "enabled");
        if (enabled && !json_object_get_boolean(enabled)) continue;
        int state = expression(field(r, "when"), eq(string(field(r, "match")), "any"), flow, NULL, NULL);
        if (state == UNKNOWN) unknown++;
        if (state != MATCH) continue;

        Json *match = json_object_new_object(), *trace = json_object_new_array(), *actions = field(r, "actions");
        json_object_object_add(match, "name", json_object_get(field(r, "name")));
        json_object_object_add(match, "priority", json_object_get(field(r, "priority")));
        json_object_object_add(match, "actions", trace);
        json_object_array_add(matches, match);
        for (size_t j = 0; j < count(actions); j++) {
            Json *a = item(actions, j), *entry = json_object_new_object(), *kind = field(a, "type");
            const char *type_name = string(kind), *result;
            json_object_object_add(entry, "type", json_object_get(kind));
            if (eq(type_name, "tag") || eq(type_name, "count")) {
                int tag = eq(type_name, "tag");
                Json *value = tag ? field(a, "value") : field(r, "id");
                result = preview_add_once(tag ? tags : counts, value) ? "included" : "duplicate";
                json_object_object_add(entry, "value", json_object_get(value));
            } else {
                Json *dscp = field(a, "dscp");
                result = winner ? "superseded" : action(a, flow);
                if (!winner) {
                    winner = field(r, "name");
                    requested = dscp;
                    outcome = result;
                    if (eq(result, "would_mark")) effective = dscp;
                    else if (eq(result, "preserve")) effective = field(flow, "stored_dscp");
                }
                json_object_object_add(entry, "dscp", json_object_get(dscp));
            }
            json_object_object_add(entry, "result", json_object_new_string(result));
            json_object_array_add(trace, entry);
        }
    }
    json_object_object_add(marking, "winner", json_object_get(winner));
    json_object_object_add(marking, "dscp", json_object_get(requested));
    json_object_object_add(marking, "action", json_object_new_string(outcome));
    json_object_object_add(out, "available", json_object_new_boolean(available));
    json_object_object_add(out, "unknown", json_object_new_int(unknown));
    json_object_object_add(out, "matches", matches);
    json_object_object_add(out, "tags", tags);
    json_object_object_add(out, "counts", counts);
    json_object_object_add(out, "marking", marking);
    json_object_object_add(out, "effectiveDscp", json_object_get(effective));
    return out;
}
