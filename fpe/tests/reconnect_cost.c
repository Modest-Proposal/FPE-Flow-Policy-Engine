/*
 * Run inside the edge of a disposable IPv4 forwarding fixture.
 * Arguments are client netns, server netns, distributor socket path, fped,
 * marker object, policy, global default (0/1), expected inheritance (0/1).
 */
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include "../src/conntrack_request.h"
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { trial_count = 150, flow_count = 6000, fixed_port = 49001, server_port = 49002 };
static pid_t daemon_pid;
static int writer;
static FILE *decisions;

static void checked(int result, const char *action)
{
    if (result < 0) {
        perror(action);
        exit(1);
    }
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    checked(clock_gettime(CLOCK_MONOTONIC, &ts), "clock_gettime");
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void stop_daemon(void)
{
    if (daemon_pid > 0) {
        kill(daemon_pid, SIGTERM);
        waitpid(daemon_pid, NULL, 0);
    }
}

static struct sockaddr_in address(const char *ip, unsigned int port)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1)
        exit(2);
    return addr;
}

static void enter(const char *name)
{
    char path[256];
    if (snprintf(path, sizeof(path), "/run/netns/%s", name) >= (int)sizeof(path))
        exit(2);
    int fd = open(path, O_RDONLY);
    checked(fd, "open namespace");
    checked(setns(fd, CLONE_NEWNET), "enter namespace");
    close(fd);
}

static int endpoint(struct sockaddr_in addr)
{
    int socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
    checked(socket_fd, "UDP socket");
    int yes = 1;
    struct timeval timeout = { .tv_sec = 2 };
    checked(setsockopt(socket_fd, IPPROTO_IP, IP_RECVTOS, &yes, sizeof(yes)), "IP_RECVTOS");
    checked(setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), "UDP timeout");
    checked(bind(socket_fd, (struct sockaddr *)&addr, sizeof(addr)), "bind UDP");
    return socket_fd;
}

static int packet(int source, int destination, const struct sockaddr_in *addr)
{
    char payload = 'x';
    checked(sendto(source, &payload, 1, 0, (const struct sockaddr *)addr, sizeof(*addr)), "send UDP");
    struct iovec data = { .iov_base = &payload, .iov_len = 1 };
    union { struct cmsghdr alignment; char bytes[CMSG_SPACE(sizeof(int))]; } ancillary;
    struct msghdr msg = {
        .msg_iov = &data, .msg_iovlen = 1, .msg_control = ancillary.bytes,
        .msg_controllen = sizeof(ancillary.bytes),
    };
    checked(recvmsg(destination, &msg, 0), "receive UDP");
    for (struct cmsghdr *header = CMSG_FIRSTHDR(&msg); header;
         header = CMSG_NXTHDR(&msg, header)) {
        if (header->cmsg_level == IPPROTO_IP && header->cmsg_type == IP_TOS)
            return *CMSG_DATA(header) >> 2;
    }
    fputs("Missing receiver DSCP\n", stderr);
    exit(1);
}

static void event(const char *kind, unsigned int port, unsigned int peer_port)
{
    char json[320], prefix[6];
    int len = snprintf(json, sizeof(json), "{\"flow_event_name\":\"%s\",\"l4_proto\":\"udp\","
        "\"src_ip\":\"192.0.2.2\",\"dst_ip\":\"198.18.0.2\","
        "\"src_port\":%u,\"dst_port\":%u,\"ndpi\":{\"proto\":\"Video\"}}\n", kind, port, peer_port);
    if (len <= 0 || len >= (int)sizeof(json))
        exit(2);
    snprintf(prefix, sizeof(prefix), "%05d", len);
    if (write(writer, prefix, 5) != 5 || write(writer, json, (size_t)len) != len) {
        perror("distributor write");
        exit(1);
    }
}

static void confirm_video(void)
{
    event("detected", fixed_port, server_port);
    struct pollfd wait = { .fd = fileno(decisions), .events = POLLIN };
    char decision[2048];
    if (poll(&wait, 1, 3000) != 1 || !fgets(decision, sizeof(decision), decisions) ||
        !strstr(decision, "\"conntrack\":\"found\"")) {
        fputs("FPE did not acknowledge the classification for this connection\n", stderr);
        exit(1);
    }
}

static uint64_t cpu_ticks(void)
{
    char path[64], record[2048];
    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)daemon_pid);
    FILE *file = fopen(path, "r");
    if (!file || !fgets(record, sizeof(record), file)) {
        perror("read daemon stat");
        exit(1);
    }
    fclose(file);
    char *field = strrchr(record, ')'), *end;
    if (!field)
        exit(1);
    field += 2;
    for (int i = 3; i < 14; ++i) {
        field = strchr(field, ' ');
        if (!field)
            exit(1);
        ++field;
    }
    uint64_t user = strtoull(field, &end, 10);
    return user + strtoull(end, NULL, 10);
}

static void await_mark(int client, int server, const struct sockaddr_in *target, int mark,
                       uint64_t timeout_ns)
{
    const uint64_t start = now_ns();
    do {
        if (packet(client, server, target) == mark)
            return;
        usleep(100);
    } while (now_ns() - start < timeout_ns);
    fprintf(stderr, "Timed out waiting for DSCP %d\n", mark);
    exit(1);
}

static int order(const void *a, const void *b)
{
    uint64_t first = *(const uint64_t *)a, second = *(const uint64_t *)b;
    return (first > second) - (first < second);
}

static int delete_flow(struct mnl_socket *tracker, const struct flow_tuple *tuple, uint32_t seq)
{
    _Alignas(struct nlmsghdr) char buf[8192];
    struct nlmsghdr *msg = ct_request(buf, IPCTNL_MSG_CT_DELETE, seq, tuple, 0);
    msg->nlmsg_flags |= NLM_F_ACK;
    if (mnl_socket_sendto(tracker, msg, msg->nlmsg_len) < 0)
        return -1;
    int len = mnl_socket_recvfrom(tracker, buf, sizeof(buf));
    return len < 0 ? -1 : mnl_cb_run(buf, len, seq, mnl_socket_get_portid(tracker), NULL, NULL);
}

int main(int argc, char **argv)
{
    if (argc != 9)
        return 2;
    const int expect_inheritance = atoi(argv[8]);
    const struct sockaddr_in client_addr = address("192.0.2.2", fixed_port);
    const struct sockaddr_in target = address("198.18.0.2", server_port);
    const int edge = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    checked(edge, "open edge namespace");
    enter(argv[1]);
    int client = endpoint(client_addr);
    enter(argv[2]);
    int server = endpoint(target);
    checked(setns(edge, CLONE_NEWNET), "return to edge");

    int broker = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    checked(broker, "broker socket");
    struct sockaddr_un sock = { .sun_family = AF_UNIX };
    if (snprintf(sock.sun_path, sizeof(sock.sun_path), "%s", argv[3]) >= (int)sizeof(sock.sun_path))
        return 2;
    checked(bind(broker, (struct sockaddr *)&sock, sizeof(sock)), "bind broker");
    checked(listen(broker, 1), "listen broker");
    int output[2];
    checked(pipe2(output, O_CLOEXEC), "create decision pipe");
    daemon_pid = fork();
    checked(daemon_pid, "fork fped");
    if (!daemon_pid) {
        setenv("FPE_RETENTION", argv[7], 1);
        checked(dup2(output[1], STDOUT_FILENO), "connect decision pipe");
        close(client);
        close(server);
        execl(argv[4], argv[4], "--socket", argv[3], "--conntrack-zone", "0", "--wan-interface",
              "wan0", "--tc-bpf-object", argv[5], "--policy", argv[6],
              "--tc-upload-interface", "lan0", "--tc-wan-interface", "wan0", NULL);
        _exit(127);
    }
    atexit(stop_daemon);
    close(output[1]);
    decisions = fdopen(output[0], "r");
    if (!decisions)
        return 1;
    struct timeval timeout = { .tv_sec = 5 };
    checked(setsockopt(broker, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), "broker timeout");
    writer = accept(broker, NULL, NULL);
    checked(writer, "accept fped");
    if (packet(client, server, &target) != 0)
        return 1;
    confirm_video();
    await_mark(client, server, &target, 26, 3000000000);

    struct mnl_socket *tracker = mnl_socket_open(NETLINK_NETFILTER);
    if (!tracker)
        return 1;
    checked(mnl_socket_bind(tracker, 0, MNL_SOCKET_AUTOPID), "bind conntrack socket");
    struct flow_tuple tuple = {
        .family = AF_INET, .protocol = IPPROTO_UDP,
        .src_port = ntohs(client_addr.sin_port), .dst_port = ntohs(target.sin_port)
    };
    memcpy(tuple.src, &client_addr.sin_addr, 4);
    memcpy(tuple.dst, &target.sin_addr, 4);

    uint64_t replacement[trial_count], packet_ns[flow_count];
    unsigned int first_marked = 0, verified_mark = 0;
    for (unsigned int i = 0; i < trial_count; ++i) {
        checked(delete_flow(tracker, &tuple, i + 1), "delete tracked UDP flow");
        uint64_t first_start = now_ns();
        int first = packet(client, server, &target);
        first_marked += first == 26;
        if (expect_inheritance && getenv("FPE_TEST_DPI_RECONNECT")) {
            await_mark(client, server, &target, 0, 150000000);
            event("new", fixed_port, server_port);
            first = packet(client, server, &target);
        }
        int expected = expect_inheritance ? 26 : 0;
        replacement[i] = 0;
        if (first != expected) {
            await_mark(client, server, &target, expected, 150000000);
            replacement[i] = now_ns() - first_start;
        }
        if (expect_inheritance) {
            /* A transient old mark on the first packet is indistinguishable.
             * Check again after the controller has processed lifecycle events. */
            usleep(2000);
        }
        verified_mark += packet(client, server, &target) == expected &&
                         packet(server, client, &client_addr) == expected;
        confirm_video();
        await_mark(client, server, &target, 26, 150000000);
    }
    qsort(replacement, trial_count, sizeof(replacement[0]), order);
    printf("reuse trials=%d first_af31=%u settled_correct=%u p50_probe_us=%.1f p95_probe_us=%.1f\n",
           trial_count, first_marked, verified_mark, replacement[trial_count / 2] / 1000.0,
           replacement[trial_count * 95 / 100] / 1000.0);

    int sockets[64];
    enter(argv[1]);
    for (unsigned int i = 0; i < 64; ++i)
        sockets[i] = endpoint(address("192.0.2.2", 30000 + i));
    checked(setns(edge, CLONE_NEWNET), "return to edge");
    /* Rotate distinct destination ports in batches. Bound the offered rate so
     * the fixture does not monopolize the router during measurement. */
    struct sockaddr_in targets[94];
    int receivers[94];
    enter(argv[2]);
    for (unsigned int i = 0; i < 94; ++i) {
        targets[i] = address("198.18.0.2", 31000 + i);
        receivers[i] = endpoint(targets[i]);
    }
    checked(setns(edge, CLONE_NEWNET), "return to edge");
    const uint64_t cpu_before = cpu_ticks();
    const uint64_t load_start = now_ns();
    for (unsigned int i = 0; i < flow_count; ++i) {
        uint64_t packet_start = now_ns();
        packet(sockets[i % 64], receivers[i / 64], &targets[i / 64]);
        packet_ns[i] = now_ns() - packet_start;
        event("new", 30000 + i % 64, 31000 + i / 64);
        uint64_t due = load_start + (uint64_t)(i + 1) * 1000000;
        struct timespec t = { .tv_sec = due / 1000000000, .tv_nsec = due % 1000000000 };
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL);
    }
    uint64_t duration = now_ns() - load_start;
    uint64_t cpu_delta = cpu_ticks() - cpu_before;
    qsort(packet_ns, flow_count, sizeof(packet_ns[0]), order);
    printf("churn flows=%d duration_s=%.3f daemon_cpu_ms=%.1f packet_p50_us=%.1f packet_p95_us=%.1f\n",
           flow_count, duration / 1e9, cpu_delta * 1000.0 / sysconf(_SC_CLK_TCK),
           packet_ns[flow_count / 2] / 1000.0, packet_ns[flow_count * 95 / 100] / 1000.0);
    mnl_socket_close(tracker);
    return verified_mark == trial_count ? 0 : 1;
}
