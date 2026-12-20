/* Build with src/flowpolicy/policy.c and json-c. */
#include "policy.h"

#include <assert.h>
#include <float.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static Json *validated(const char *text)
{
    return policy_load(text, strlen(text));
}

static void check(const struct policy_plan *plan, Json *rules, Json *flow, int expected)
{
    int interpreted = policy_winner(rules, flow);
    int compiled = policy_compiled_winner(plan, flow);
    assert(interpreted == compiled);
    if (expected >= -1)
        assert(compiled == expected);
}

struct numeric_fixture {
    const struct policy_plan *plan;
    Json *rules;
};

static int read_key(void *context, const char *key, Json **result)
{
    return key ? json_object_object_get_ex(context, key, result) : -1;
}

static void *check_numbers(void *context)
{
    const struct numeric_fixture *fixture = context;
    const struct { const char *input; int winner; } cases[] = {
        {"{\"local_port\":443}", -1},
        {"{\"local_port\":444}", 0},
        {"{\"local_port\":443.75}", 0},
        {"{\"local_port\":443.5}", -1},
        {"{\"decimal\":443}", LDBL_MANT_DIG > DBL_MANT_DIG ? 1 : -1},
        {"{\"counter\":18446744073709551615}", 2},
        {"{\"counter\":18446744073709551614}", -1},
        {"{\"actual_decimal\":9007199254740993.0}", LDBL_MANT_DIG > DBL_MANT_DIG ? 3 : -1},
        {"{\"signed\":-3}", 4},
        {"{\"signed\":-2}", -1},
    };
    Json *flows[sizeof(cases) / sizeof(cases[0])];
    for (size_t i = 0; i < sizeof(flows) / sizeof(flows[0]); i++) {
        flows[i] = json_tokener_parse(cases[i].input);
        assert(flows[i]);
    }
    for (unsigned iteration = 0; iteration < 500; iteration++)
        for (size_t i = 0; i < sizeof(flows) / sizeof(flows[0]); i++) {
            check(fixture->plan, fixture->rules, flows[i], cases[i].winner);
            assert(policy_compiled_winner_lazy(fixture->plan, read_key, NULL, flows[i], false) == cases[i].winner);
        }
    for (size_t i = 0; i < sizeof(flows) / sizeof(flows[0]); i++)
        json_object_put(flows[i]);
    return NULL;
}

static void check_shared_numbers(void)
{
    const char *text =
        "{\"version\":2,\"rules\":["
        "{\"name\":\"fractional port\",\"dscp\":0,\"match\":\"all\",\"when\":[{\"path\":\"/local_port\",\"op\":\"gt\",\"value\":443.5}]},"
        "{\"name\":\"decimal threshold\",\"dscp\":0,\"match\":\"all\",\"when\":[{\"path\":\"/decimal\",\"op\":\"lt\",\"value\":443.000000000000001}]},"
        "{\"name\":\"uint64 boundary\",\"dscp\":0,\"match\":\"all\",\"when\":[{\"path\":\"/counter\",\"op\":\"ge\",\"value\":18446744073709551615}]},"
        "{\"name\":\"integer threshold\",\"dscp\":0,\"match\":\"all\",\"when\":[{\"path\":\"/actual_decimal\",\"op\":\"gt\",\"value\":9007199254740992}]},"
        "{\"name\":\"negative threshold\",\"dscp\":0,\"match\":\"all\",\"when\":[{\"path\":\"/signed\",\"op\":\"le\",\"value\":-2.5}]}]}";
    Json *document = validated(text);
    Json *rules = json_object_object_get(document, "rules");
    struct policy_plan *plan = policy_compile(rules);
    assert(plan);
    struct numeric_fixture fixture = {plan, rules};
    pthread_t workers[4];
    for (size_t i = 0; i < sizeof(workers) / sizeof(workers[0]); i++)
        assert(!pthread_create(&workers[i], NULL, check_numbers, &fixture));
    for (size_t i = 0; i < sizeof(workers) / sizeof(workers[0]); i++)
        assert(!pthread_join(workers[i], NULL));
    free(plan);
    json_object_put(document);
    puts("Shared-policy numeric comparisons passed with four concurrent readers.");
}

static void check_cidr(void)
{
    int fam = 0;
    uint8_t addr[16];
    uint8_t prefix = 0;
    assert(policy_parse_cidr("192.168.1.0/24", &fam, addr, &prefix) && fam == 4 && prefix == 24);
    assert(policy_parse_cidr("0.0.0.0/0", &fam, addr, &prefix) && fam == 4 && prefix == 0);
    assert(policy_parse_cidr("2001:db8::/32", &fam, addr, &prefix) && fam == 6 && prefix == 32);
    assert(policy_parse_cidr("::1/128", &fam, addr, &prefix) && fam == 6 && prefix == 128);
    assert(!policy_parse_cidr("192.168.1.0/33", NULL, NULL, NULL));
    assert(!policy_parse_cidr("2001:db8::/129", NULL, NULL, NULL));
    assert(!policy_parse_cidr("192.168.1.0/08", NULL, NULL, NULL));
    assert(!policy_parse_cidr("192.168.1.0", NULL, NULL, NULL));
    assert(!policy_parse_cidr("999.1.1.1/24", NULL, NULL, NULL));
    assert(!policy_parse_cidr("192.168.1.0/-1", NULL, NULL, NULL));
    assert(!policy_parse_cidr("not-an-ip/24", NULL, NULL, NULL));

    const char *text =
        "{\"version\":2,\"rules\":["
        "{\"name\":\"v4-subnet\",\"priority\":10,\"dscp\":26,\"match\":\"all\","
         "\"when\":[{\"path\":\"/local_ip\",\"op\":\"cidr\",\"value\":\"192.168.1.0/24\"}]},"
        "{\"name\":\"v6-subnet\",\"priority\":20,\"dscp\":32,\"match\":\"all\","
         "\"when\":[{\"path\":\"/local_ip\",\"op\":\"cidr\",\"value\":\"2001:db8:1::/48\"}]},"
        "{\"name\":\"v4-any\",\"priority\":30,\"dscp\":8,\"match\":\"all\","
         "\"when\":[{\"path\":\"/other_ip\",\"op\":\"cidr\",\"value\":\"0.0.0.0/0\"}]}]}";
    Json *document = validated(text);
    Json *rules = json_object_object_get(document, "rules");
    struct policy_plan *plan = policy_compile(rules);
    assert(plan);
    const struct { const char *input; int winner; } cases[] = {
        {"{\"local_ip\":\"192.168.1.42\"}", 0},
        {"{\"local_ip\":\"192.168.2.42\"}", -1},
        {"{\"local_ip\":\"2001:db8:1:abcd::5\"}", 1},
        {"{\"local_ip\":\"2001:db8:2::5\"}", -1},
        {"{\"local_ip\":\"2001:db8:2::5\",\"other_ip\":\"198.51.100.2\"}", 2},
        {"{\"local_ip\":\"192.168.2.42\",\"other_ip\":\"2001:db8:2::2\"}", -1},
        {"{\"local_ip\":12345}", -1},
        {"{\"local_ip\":\"invalid\",\"other_ip\":\"invalid\"}", -1},
        {"{\"local_ip\":null,\"other_ip\":\"0.0.0.0\"}", 2},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        Json *flow = json_tokener_parse(cases[i].input);
        assert(flow);
        check(plan, rules, flow, cases[i].winner);
        assert(policy_compiled_winner_lazy(plan, read_key, NULL, flow, false) == cases[i].winner);
        json_object_put(flow);
    }
    free(plan);
    json_object_put(document);
    puts("Compiled and interpreted CIDR policy checks passed.");
}

int main(void)
{
    const char *text =
        "{\"version\":2,\"rules\":["
        "{\"name\":\"fallback\",\"priority\":40,\"dscp\":8,\"match\":\"all\","
         "\"when\":[{\"path\":\"/app\",\"op\":\"eq\",\"value\":\"Video\"}]},"
        "{\"name\":\"terminal\",\"priority\":10,\"dscp\":null,\"match\":\"all\","
         "\"when\":[{\"path\":\"/reason\",\"op\":\"eq\",\"value\":null}]},"
        "{\"name\":\"grouped\",\"priority\":20,\"dscp\":0,\"match\":\"all\","
         "\"when\":[{\"group\":[{\"path\":\"/n\",\"op\":\"eq\",\"value\":7},"
         "{\"path\":\"/blocked\",\"op\":\"exists\",\"join\":\"or_not\"}]},"
         "{\"path\":\"/app\",\"op\":\"eq\",\"value\":\"Video\",\"join\":\"and\"}]},"
        "{\"name\":\"complex\",\"priority\":30,\"dscp\":26,\"match\":\"any\","
         "\"when\":[{\"path\":\"/event/a~1b\",\"op\":\"ieq\",\"value\":\"camera\"},"
         "{\"path\":\"/event/ip\",\"op\":\"cidr\",\"value\":\"192.0.2.128/25\"},"
         "{\"path\":\"/app\",\"op\":\"eq\",\"value\":\"Games\",\"negate\":true}]}]}";
    Json *document = validated(text), *rules = json_object_object_get(document, "rules");
    struct policy_plan *plan = policy_compile(rules);
    assert(plan);
    const struct { const char *input; int winner; } explicit[] = {
        {"{}", -1},
        {"{\"app\":\"Games\"}", -1},
        {"{\"app\":\"Video\",\"reason\":null}", 0},
        {"{\"app\":\"Video\"}", 1},
        {"{\"app\":\"Video\",\"blocked\":null}", 2},
        {"{\"app\":\"Video\",\"blocked\":true,\"n\":7}", 1},
        {"{\"app\":\"Games\",\"event\":{\"a/b\":\"CAMERA\"}}", 2},
        {"{\"app\":\"Games\",\"event\":{\"ip\":\"192.0.2.127\"}}", -1},
        {"{\"app\":\"Games\",\"event\":{\"ip\":\"192.0.2.128\"}}", 2},
    };
    for (size_t i = 0; i < sizeof(explicit) / sizeof(explicit[0]); i++) {
        Json *flow = json_tokener_parse(explicit[i].input);
        check(plan, rules, flow, explicit[i].winner);
        json_object_put(flow);
    }

    const char *const values[] = {NULL, "null", "true", "7", "\"7\"", "\"Video\"", "\"Games\""};
    const char *const names[] = {"app", "reason", "n", "blocked"};
    const unsigned int choices = sizeof(values) / sizeof(values[0]);
    for (unsigned int sample = 0; sample < choices * choices * choices * choices; sample++) {
        Json *flow = json_object_new_object();
        unsigned int state = sample;
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++, state /= choices)
            if (values[state % choices])
                json_object_object_add(flow, names[i], json_tokener_parse(values[state % choices]));
        check(plan, rules, flow, -2);
        json_object_put(flow);
    }
    free(plan);
    json_object_put(document);
    check_shared_numbers();
    check_cidr();
    puts("Compiled first-match parity passed for grouped conditions, priority, null, missing fields and fallback operators.");
}
