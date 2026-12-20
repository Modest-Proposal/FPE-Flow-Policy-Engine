/* Keep the real TC backend live across policy swaps, without any DPI writer. */
#include "policy.h"
#include "tc_backend.h"
#include <assert.h>
#include <arpa/inet.h>
#include <json-c/json.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    assert(argc == 4);
    struct policy policy = {0};
    assert(!policy_load(&policy, argv[3]));
    struct conntrack_capabilities caps = conntrack_capabilities_read();
    unsigned char router[6] = {2, 0, 0, 0, 0, 1};
    const char *early_obj = argv[2][0] ? argv[2] : NULL;
    struct tc_early early = { .object = early_obj, .policy = &policy, .caps = &caps,
                              .lan_capture = true, .capture_mac = router };
    struct tc_interfaces interfaces = { .early = &early, .upload = {"lan0"}, .wan = {"wan0"},
                                        .upload_count = 1, .wan_count = 1 };
    struct tc_backend *tc = tc_backend_open(argv[1], "wan0", &interfaces, NULL, 64, true);
    assert(tc && early.active == (early_obj != NULL));
    policy_close(&policy);
    for (;;) {
        struct json_object *metrics = tc_backend_metrics(tc, false);
        puts(json_object_to_json_string(metrics));
        json_object_put(metrics);
        fflush(stdout);
        int cmd = getchar();
        if (cmd == EOF)
            break;
        if (cmd == '+' || cmd == '-' || cmd == 'g' || cmd == 'r') {
            struct conntrack_result flow = {
                .source_nat = true, .id = 1,
                .original = { .family = AF_INET, .protocol = IPPROTO_UDP, .src_port = 49001, .dst_port = 49002 },
                .response = { .family = AF_INET, .protocol = IPPROTO_UDP, .src_port = 49002, .dst_port = 49003 },
            };
            assert(inet_pton(AF_INET, "192.0.2.2", flow.original.src) == 1);
            assert(inet_pton(AF_INET, "198.18.0.2", flow.original.dst) == 1);
            assert(inet_pton(AF_INET, "198.18.0.2", flow.response.src) == 1);
            assert(inet_pton(AF_INET, "198.18.0.1", flow.response.dst) == 1);
            if (cmd == 'g') {
                /* A different private tuple reuses both translated port and numeric ID. */
                assert(tc_backend_retain(tc, &flow, UINT64_MAX) == 1);
                struct conntrack_result next = flow;
                next.original.src_port++;
                assert(!tc_backend_write(tc, &next, UINT64_MAX, 0, 0));
                assert(!tc_backend_retain(tc, &flow, 0));
            } else {
                if (cmd == 'r')
                    flow.original.src_port++;
                assert(!tc_backend_write(tc, &flow, cmd == '+' ? UINT64_MAX : 0, 0, 0));
            }
            continue;
        }
        policy = (struct policy){0};
        assert(!policy_load(&policy, argv[3]));
        puts(tc_backend_publish(tc, &policy, router) ? "rejected" : "published");
        policy_close(&policy);
    }
    tc_backend_close(tc);
}
