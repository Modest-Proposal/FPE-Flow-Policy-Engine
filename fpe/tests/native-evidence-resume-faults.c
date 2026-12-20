/* Focused unit/fault test for #208 native_evidence.c blockers:
 * 1. Retry on SAME capture & segment with a new attempt after a recoverable failure (no daemon restart)
 * 2. Stale segment-0 stop does NOT stop an active segment-1 writer
 * 3. Before-writer-read pending-resume cancellation authoritatively acknowledged in status.json
 * 4. Interrupted publication recovery on startup (valid prefix truncated back to exact prev_bytes;
 *    corrupted prefix marked interrupted instead of advertising broken finished file)
 */
#define _GNU_SOURCE
#include "conntrack.h"
#include "native_evidence.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

const char *native_retire_reason_name(enum native_retire_reason r) { (void)r; return "destroy"; }

static void write_file(const char *path, const char *data)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s.next", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    size_t len = strlen(data);
    assert(write(fd, data, len) == (ssize_t)len);
    assert(close(fd) == 0);
    assert(rename(tmp, path) == 0);
}

static struct json_object *read_status(const char *dir)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/status.json", dir);
    FILE *f = fopen(path, "r");
    if (!f)
        return NULL;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return json_tokener_parse(buf);
}

static struct json_object *wait_field_int(const char *dir, const char *key, int64_t expected)
{
    for (int i = 0; i < 80; ++i) {
        struct json_object *st = read_status(dir);
        struct json_object *o = NULL;
        if (st && json_object_object_get_ex(st, key, &o) && json_object_is_type(o, json_type_int) &&
            json_object_get_int64(o) == expected)
            return st;
        json_object_put(st);
        usleep(25000);
    }
    fprintf(stderr, "FAIL: timed out waiting for %s=%lld\n", key, (long long)expected);
    abort();
}

static struct json_object *wait_state(const char *dir, const char *state, int seg)
{
    for (int i = 0; i < 80; ++i) {
        struct json_object *st = read_status(dir);
        struct json_object *so = NULL, *go = NULL;
        if (st && json_object_object_get_ex(st, "state", &so) &&
            strcmp(json_object_get_string(so), state) == 0 &&
            json_object_object_get_ex(st, "segment", &go) &&
            json_object_get_int(go) == seg)
            return st;
        json_object_put(st);
        usleep(25000);
    }
    fprintf(stderr, "FAIL: timed out waiting for state=%s seg=%d\n", state, seg);
    abort();
}

int main(void)
{
    char tmpl[] = "/tmp/fpe208-fault-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    assert(chmod(dir, 0700) == 0);

    char req_path[512], log_path[512], st_path[512];
    snprintf(req_path, sizeof(req_path), "%s/request.json", dir);
    snprintf(log_path, sizeof(log_path), "%s/events.jsonl", dir);
    snprintf(st_path, sizeof(st_path), "%s/status.json", dir);

    const char *sid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    struct native_evidence *ev = native_evidence_open(dir);
    assert(ev != NULL);

    /* Start -> Stop segment 0 */
    char buf[512];
    snprintf(buf, sizeof(buf),
             "{\"id\":\"%s\",\"active\":true,\"mode\":\"reduced\",\"mib\":8,\"duration_seconds\":60}\n", sid);
    write_file(req_path, buf);
    json_object_put(wait_state(dir, "recording", 0));

    snprintf(buf, sizeof(buf), "{\"id\":\"%s\",\"active\":false}\n", sid);
    write_file(req_path, buf);
    struct json_object *fin0 = wait_state(dir, "finished", 0);
    struct json_object *bo = NULL;
    assert(json_object_object_get_ex(fin0, "bytes", &bo));
    int64_t bytes0 = json_object_get_int64(bo);
    json_object_put(fin0);

    /* 1. Recoverable failure on segment 1 attempt 1 (invalid ring_capacity=1) -> retry on SAME capture & segment with attempt 2 succeeds! */
    snprintf(buf, sizeof(buf),
             "{\"id\":\"%s\",\"active\":true,\"resume\":true,\"segment\":1,\"attempt\":1,\"ring_capacity\":1}\n", sid);
    write_file(req_path, buf);
    struct json_object *fail1 = wait_field_int(dir, "failed_resume_attempt", 1);
    struct json_object *so = NULL;
    assert(json_object_object_get_ex(fail1, "state", &so) && strcmp(json_object_get_string(so), "finished") == 0);
    json_object_put(fail1);

    struct stat fst;
    assert(stat(log_path, &fst) == 0 && fst.st_size == bytes0);

    /* Retry SAME capture & SAME segment 1 with attempt 2 (no daemon restart!) */
    snprintf(buf, sizeof(buf),
             "{\"id\":\"%s\",\"active\":true,\"resume\":true,\"segment\":1,\"attempt\":2}\n", sid);
    write_file(req_path, buf);
    json_object_put(wait_state(dir, "recording", 1));

    /* 2. Stale segment-0 stop AND omitted-segment stop MUST NOT stop active segment-1 writer */
    snprintf(buf, sizeof(buf), "{\"id\":\"%s\",\"active\":false,\"segment\":0}\n", sid);
    write_file(req_path, buf);
    usleep(120000);
    struct json_object *still_rec = read_status(dir);
    assert(still_rec != NULL);
    assert(json_object_object_get_ex(still_rec, "state", &so) && strcmp(json_object_get_string(so), "recording") == 0);
    struct json_object *cp_o = NULL;
    assert(json_object_object_get_ex(still_rec, "completed", &cp_o) && json_object_is_type(cp_o, json_type_object));
    /* Snapshot published recording status.json (with completed checkpoint) to simulate crash recovery below */
    const char *rec1_json_str = strdup(json_object_to_json_string_ext(still_rec, JSON_C_TO_STRING_PLAIN));
    assert(rec1_json_str != NULL);
    json_object_put(still_rec);

    snprintf(buf, sizeof(buf), "{\"id\":\"%s\",\"active\":false}\n", sid);
    write_file(req_path, buf);
    usleep(120000);
    still_rec = read_status(dir);
    assert(still_rec != NULL);
    assert(json_object_object_get_ex(still_rec, "state", &so) && strcmp(json_object_get_string(so), "recording") == 0);
    json_object_put(still_rec);

    /* Matching segment-1 stop DOES stop cleanly */
    snprintf(buf, sizeof(buf), "{\"id\":\"%s\",\"active\":false,\"segment\":1,\"attempt\":3}\n", sid);
    write_file(req_path, buf);
    struct json_object *fin1 = wait_state(dir, "finished", 1);
    assert(json_object_object_get_ex(fin1, "bytes", &bo));
    int64_t bytes1 = json_object_get_int64(bo);
    assert(bytes1 > bytes0);
    json_object_put(fin1);

    /* 3. Before-writer-read pending-resume cancellation authoritatively acknowledged in status.json */
    snprintf(buf, sizeof(buf), "{\"id\":\"%s\",\"active\":false,\"segment\":2,\"attempt\":4}\n", sid);
    write_file(req_path, buf);
    struct json_object *ack = wait_field_int(dir, "last_attempt", 4);
    assert(json_object_object_get_ex(ack, "state", &so) && strcmp(json_object_get_string(so), "finished") == 0);
    assert(json_object_object_get_ex(ack, "bytes", &bo) && json_object_get_int64(bo) == bytes1);
    json_object_put(ack);

    native_evidence_close(ev);

    /* 4a. Interrupted publication recovery on startup: append uncommitted tail while status.json stays finished at bytes1 */
    int fd = open(log_path, O_WRONLY | O_APPEND);
    assert(fd >= 0);
    const char *tail = "{\"type\":\"resume\",\"segment\":2}\n";
    assert(write(fd, tail, strlen(tail)) == (ssize_t)strlen(tail));
    close(fd);
    assert(stat(log_path, &fst) == 0 && fst.st_size > bytes1);

    ev = native_evidence_open(dir);
    assert(ev != NULL);
    assert(stat(log_path, &fst) == 0 && fst.st_size == bytes1);
    struct json_object *recov = read_status(dir);
    assert(recov && json_object_object_get_ex(recov, "state", &so) && strcmp(json_object_get_string(so), "finished") == 0);
    json_object_put(recov);
    native_evidence_close(ev);

    /* 4b. Published-resume crash recovery: recording status.json with completed checkpoint + extra tail
     *     MUST truncate back to exact completed segment-0 prefix, restore finished status, and remove stale request.json */
    write_file(st_path, rec1_json_str);
    free((void *)rec1_json_str);
    snprintf(buf, sizeof(buf), "{\"id\":\"%s\",\"active\":true,\"resume\":true,\"segment\":1,\"attempt\":2}\n", sid);
    write_file(req_path, buf);
    ev = native_evidence_open(dir);
    assert(ev != NULL);
    assert(stat(log_path, &fst) == 0 && fst.st_size == bytes0);
    assert(stat(req_path, &fst) != 0);
    struct json_object *cp_recov = read_status(dir);
    struct json_object *go = NULL;
    assert(cp_recov && json_object_object_get_ex(cp_recov, "state", &so) && strcmp(json_object_get_string(so), "finished") == 0);
    assert(json_object_object_get_ex(cp_recov, "segment", &go) && json_object_get_int(go) == 0);
    assert(json_object_object_get_ex(cp_recov, "bytes", &bo) && json_object_get_int64(bo) == bytes0);
    assert(!json_object_object_get_ex(cp_recov, "completed", &cp_o));
    json_object_put(cp_recov);
    native_evidence_close(ev);

    /* 4c. If prefix itself is corrupted AND size mismatches, startup marks status interrupted (never advertises broken finished) */
    fd = open(log_path, O_RDWR);
    assert(fd >= 0);
    assert(lseek(fd, bytes0 - 2, SEEK_SET) == bytes0 - 2);
    assert(write(fd, "X\n{\"type\":\"resume\"}\n", 20) == 20);
    close(fd);
    ev = native_evidence_open(dir);
    assert(ev != NULL);
    struct json_object *broken = read_status(dir);
    assert(broken && json_object_object_get_ex(broken, "state", &so) && strcmp(json_object_get_string(so), "interrupted") == 0);
    json_object_put(broken);
    native_evidence_close(ev);

    unlink(req_path);
    unlink(log_path);
    unlink(st_path);
    rmdir(dir);

    /* 5. Cold-boot clean runtime tree (#219): absent /var/run/fpe-native parent must pass side-effect-free
     *    preflight, create 0700 parent + 0700 leaf on first start, pass restart, and reject symlinks/unsafe dirs */
    char cold_tmpl[] = "/tmp/fpe219-cold-XXXXXX";
    char *cold_root = mkdtemp(cold_tmpl);
    assert(cold_root != NULL);
    assert(chmod(cold_root, 0755) == 0);

    char rt_dir[512], ev_sub[512], sym_parent[512], sym_ev[512], unsafe_parent[512], unsafe_ev[512], bad_leaf[512];
    snprintf(rt_dir, sizeof(rt_dir), "%s/fpe-native", cold_root);
    snprintf(ev_sub, sizeof(ev_sub), "%s/fpe-native/evidence", cold_root);

    /* 5a. Preflight succeeds with absent runtime parent and creates NOTHING (side-effect-free) */
    assert(native_evidence_check(ev_sub) == 0);
    assert(lstat(rt_dir, &fst) != 0 && errno == ENOENT);
    assert(lstat(ev_sub, &fst) != 0 && errno == ENOENT);

    /* 5b. First start creates 0700 runtime parent and 0700 evidence dir; restart also passes */
    ev = native_evidence_open(ev_sub);
    assert(ev != NULL);
    assert(lstat(rt_dir, &fst) == 0 && S_ISDIR(fst.st_mode) && (fst.st_mode & 0777) == 0700);
    assert(lstat(ev_sub, &fst) == 0 && S_ISDIR(fst.st_mode) && (fst.st_mode & 0777) == 0700);
    native_evidence_close(ev);
    assert(native_evidence_check(ev_sub) == 0);
    ev = native_evidence_open(ev_sub);
    assert(ev != NULL);
    native_evidence_close(ev);

    /* 5c. Unsafe leaf mode (0755) rejected on check and open */
    assert(chmod(ev_sub, 0755) == 0);
    assert(native_evidence_check(ev_sub) < 0);
    assert(native_evidence_open(ev_sub) == NULL);
    assert(chmod(ev_sub, 0700) == 0);
    assert(rmdir(ev_sub) == 0);

    /* 5d. Symlink at leaf rejected on check and open */
    assert(symlink("/tmp", ev_sub) == 0);
    assert(native_evidence_check(ev_sub) < 0);
    assert(native_evidence_open(ev_sub) == NULL);
    assert(unlink(ev_sub) == 0);
    assert(rmdir(rt_dir) == 0);

    /* 5e. Symlink at parent rejected on check and open */
    snprintf(sym_parent, sizeof(sym_parent), "%s/sym-native", cold_root);
    snprintf(sym_ev, sizeof(sym_ev), "%s/sym-native/evidence", cold_root);
    assert(symlink("/tmp", sym_parent) == 0);
    assert(native_evidence_check(sym_ev) < 0);
    assert(native_evidence_open(sym_ev) == NULL);
    assert(unlink(sym_parent) == 0);

    /* 5f. Unsafe non-sticky world-writable parent (0777) rejected on check and open */
    snprintf(unsafe_parent, sizeof(unsafe_parent), "%s/unsafe", cold_root);
    snprintf(unsafe_ev, sizeof(unsafe_ev), "%s/unsafe/evidence", cold_root);
    assert(mkdir(unsafe_parent, 0777) == 0 && chmod(unsafe_parent, 0777) == 0);
    assert(native_evidence_check(unsafe_ev) < 0);
    assert(native_evidence_open(unsafe_ev) == NULL);
    /* Missing 2-level-deep parent under unsafe ancestor also rejected */
    snprintf(bad_leaf, sizeof(bad_leaf), "%s/unsafe/sub/evidence", cold_root);
    assert(native_evidence_check(bad_leaf) < 0);
    assert(native_evidence_open(bad_leaf) == NULL);
    assert(rmdir(unsafe_parent) == 0);
    assert(rmdir(cold_root) == 0);

    printf("NATIVE_EVIDENCE_RESUME_FAULTS_OK\n");
    return 0;
}
