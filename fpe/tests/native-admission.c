/* Link with native_dpi.c, -Wl,--wrap=ndpi_flow_malloc,--wrap=ndpi_detection_process_packet */
#include "native_dpi.h"
#include <assert.h>
#include <ndpi_api.h>
#include <stdio.h>

static unsigned allocations, inspections, lookups, detections;
static bool confirmed;

void *__real_ndpi_flow_malloc(size_t size);
void *__wrap_ndpi_flow_malloc(size_t size)
{
    assert(confirmed);
    allocations++;
    return __real_ndpi_flow_malloc(size);
}

extern __typeof__(ndpi_detection_process_packet) __real_ndpi_detection_process_packet;
ndpi_protocol __wrap_ndpi_detection_process_packet(struct ndpi_detection_module_struct *dpi,
    struct ndpi_flow_struct *flow, const unsigned char *packet, unsigned short length,
    uint64_t time, struct ndpi_flow_input_info *input)
{
    assert(confirmed);
    inspections++;
    return __real_ndpi_detection_process_packet(dpi, flow, packet, length, time, input);
}

static enum native_dpi_admission admit(void *data, const struct flow_tuple *tuple, uint64_t time,
    const struct native_dpi_pending *pending, struct native_dpi_binding *binding)
{
    (void)data;
    (void)time;
    lookups++;
    if (!confirmed)
        return dpi_wait;
    if (pending)
        return dpi_reject; /* No corroboration for the older packet. */
    binding->identity.id = 42;
    binding->first_is_reply = tuple->src_port == 53;
    return dpi_bind;
}

static int observe(void *data, const struct native_dpi_event *event)
{
    (void)data;
    assert(event->connection_id == 42 && event->binding->bound);
    if (event->kind == dpi_detected && event->application && !strcmp(event->application, "DNS"))
        detections++;
    return 0;
}

static void exercise(bool standard, bool reply)
{
    uint8_t frame[] = {
        2, 0, 0, 0, 0, 9, 2, 0, 0, 0, 0, 5, 0x08, 0,
        0x45, 0, 0, 58, 0, 1, 0, 0, 64, IPPROTO_UDP, 0, 0, 192, 0, 2, 10, 198, 51, 100, 2,
        0x9c, 0x40, 0, 53, 0, 38, 0, 0,
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1,
    };
    struct native_dpi *dpi = native_dpi_open_live(1, NULL, admit, observe, NULL);
    assert(dpi);
    if (standard)
        native_dpi_standard_conntrack(dpi);
    confirmed = false;
    lookups = allocations = inspections = detections = 0;
    for (unsigned i = 1; i <= 1000; i++)
        assert(native_dpi_live_packet(dpi, frame, sizeof(frame), i, i) >= 0);
    assert(lookups <= 3 && !allocations && !inspections);
    for (unsigned i = 1; i <= 200; i++) {
        frame[35] = i;
        assert(native_dpi_live_packet(dpi, frame, sizeof(frame), 1000+i, 1000+i) >= 0);
    }
    assert(!native_dpi_capacity_skips(dpi) && !allocations && !inspections);
    assert(lookups <= native_dpi_pending_limit + 5);
    native_dpi_reset(dpi);
    assert(native_dpi_live_packet(dpi, frame, sizeof(frame), 2000, 2000) == 1);
    assert(!allocations && !inspections);
    if (reply) {
        uint8_t tmp[4];
        memcpy(tmp, frame + 26, 4);
        memcpy(frame + 26, frame + 30, 4);
        memcpy(frame + 30, tmp, 4);
        memcpy(tmp, frame + 34, 2);
        memcpy(frame + 34, frame + 36, 2);
        memcpy(frame + 36, tmp, 2);
        frame[44] = 0x81;
        frame[45] = 0x83; /* DNS NXDOMAIN */
    }
    confirmed = true;
    assert(native_dpi_live_packet(dpi, frame, sizeof(frame), 2100, 2100) == 1);
    assert(allocations && inspections == 1 && detections == 1);
    native_dpi_close(dpi);
}

int main(void)
{
    for (int mode = 0; mode < 2; mode++) {
        exercise(mode, false);
        exercise(mode, true);
    }
    puts("No pre-admission allocation or inspection. DNS retry and reply passed in both modes.");
}
