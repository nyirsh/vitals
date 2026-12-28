#define _GNU_SOURCE
#include "backend.h"
#include "vitals/sony_abi.h"
#include <vita_mock.h>
#ifdef VITALS_BROWSER_MEMORY_TEST
#include "memory_tracker.h"
#endif

#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

/* vitals-ssl's host platform reads the bundle from here */
extern char vs_test_ca_path[512];
int sceSslTerm(void);

static uint64_t deadline;
static unsigned int waits, writes_waited, reads_waited;
static const void *accepted_callback, *accepted_userdata;

/* The record WebKit gets holds 32-bit pointers, as on the Vita: its memory, and the engine's
 * certificates, come from the low arena */
static unsigned char *record_arena;
static size_t record_used;
static unsigned int record_frees;
static void *arena_calloc(size_t count, size_t size) {
    void *memory = record_arena + record_used;
    assert(record_arena != NULL && count * size <= 8192 - record_used);
    record_used += (count * size + 7u) & ~(size_t)7u;
    memset(memory, 0, count * size);
    return memory;
}
static void arena_free(void *memory) {
    assert(memory != NULL);
    ++record_frees;
}
/* The engine's d2i_X509 and X509_free: each certificate its DER size */
static unsigned int certificates_made, certificates_freed;
static void *fake_d2i_x509(void **certificate, const unsigned char **der, long size) {
    long *made = arena_calloc(1, sizeof(*made));
    assert(certificate == NULL && der != NULL && *der != NULL && size > 100 && (*der)[0] == 0x30);
    *made = size;
    *der += size;
    ++certificates_made;
    return made;
}
static void fake_x509_free(void *certificate) {
    assert(certificate != NULL);
    ++certificates_freed;
}

static int validate_default_callback(const void *callback, const void *userdata) {
    return callback == accepted_callback && userdata == accepted_userdata;
}

static int timeleft(void *easy, void *unused, int during_connect) {
    uint64_t now = sceKernelGetSystemTimeWide();
    (void)easy;
    assert(unused == NULL && during_connect == 1);
    return now >= deadline ? -1 : (int)((deadline - now + 999) / 1000);
}

static int socket_wait(int read_fd, int read_fd2, int write_fd, int timeout_ms) {
    struct pollfd fd = {.fd = read_fd >= 0 ? read_fd : write_fd,
        .events = read_fd >= 0 ? POLLIN : POLLOUT};
    int result;
    assert(read_fd2 == -1 && (read_fd < 0 || write_fd < 0));
    assert(timeout_ms >= 0 && timeout_ms <= 10000);
    __atomic_add_fetch(&waits, 1, __ATOMIC_RELAXED);
    if (read_fd >= 0) __atomic_add_fetch(&reads_waited, 1, __ATOMIC_RELEASE);
    if (write_fd >= 0) __atomic_add_fetch(&writes_waited, 1, __ATOMIC_RELAXED);
    result = poll(&fd, 1, timeout_ms);
    return result < 0 && errno == EINTR ? 0 : result;
}

static int connect_socket(unsigned short port) {
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port)};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    assert(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    return fd;
}

typedef struct { void *connection; int index, result, handled; unsigned char done; } ConnectWorker;
static void *blocking_connect_worker(void *context) {
    ConnectWorker *worker = context;
    worker->result = vitals_browser_connect(worker->connection, worker->index, 0,
        &worker->done, &worker->handled);
    return NULL;
}

int main(int argc, char **argv) {
    const VitalsBrowserOps ops = {
        .timeleft = timeleft,
        .socket_wait = socket_wait,
        .is_default_ctx_callback = validate_default_callback,
        .default_ciphers = "known browser default",
        .d2i_x509 = fake_d2i_x509,
        .x509_free = fake_x509_free,
        .record_calloc = arena_calloc,
        .record_free = arena_free
    };
    const char query[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    unsigned char *arena, *connection, *easy;
    char *hostname;
    const char *scenario;
    int fd, handled, result, error;
    unsigned char done;
    size_t used = 0, sent = 0;
    unsigned char response[6000];
    unsigned int iterations = 0;
    int index, nonblocking;
    size_t ssl_offset;
#ifdef VITALS_BROWSER_MEMORY_TEST
    const int memory_case = argc == 5 && strncmp(argv[3], "memory", 6) == 0;
    VitalsMemoryStats memory_after_init = {0};
    VitalsMemoryStats memory_after_active = {0};
    VitalsMemoryStats memory_after_close = {0};
    VitalsMemoryStats memory_after_destroy = {0};
#endif

    /* The later engines' libcurl keeps things elsewhere (tests/CMakeLists.txt runs both) */
    static const VitalsCurlLayout later_layout = VITALS_CURL_LAYOUT_367;
    if (getenv("VITALS_TEST_LATER_LAYOUT") != NULL) vitals_curl = &later_layout;
    assert(argc == 5);
    scenario = argv[3];
    mock_ca_file = argv[1];
    snprintf(vs_test_ca_path, sizeof(vs_test_ca_path), "%s", argv[1]);
    arena = mmap((void *)(uintptr_t)0x24000000, 65536, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    assert(arena != MAP_FAILED && (uintptr_t)arena <= UINT32_MAX);
    connection = arena;
    easy = arena + 4096;
    record_arena = arena + 20480;
    hostname = (char *)arena + 49152;
    strcpy(hostname, "localhost");
    if (strcmp(scenario, "wrong-host") == 0 || strcmp(scenario, "host-disabled") == 0 ||
        strcmp(scenario, "wrong-host-peer-disabled") == 0 ||
        strcmp(scenario, "default-callback-wrong-host") == 0 ||
        strcmp(scenario, "sha1-wrong-host") == 0) strcpy(hostname, "wrong.invalid");
    if (strcmp(scenario, "ipv4-host") == 0) strcpy(hostname, "127.0.0.1");
    if (strcmp(scenario, "ipv6-host") == 0) strcpy(hostname, "::1");
    index = strcmp(scenario, "second-socket") == 0 ? 1 : 0;
    nonblocking = strcmp(scenario, "blocking") != 0 && strcmp(scenario, "timeout") != 0;
    ssl_offset = VITALS_CURL_SSL_OFFSET + VITALS_CURL_SSL_STRIDE * (unsigned int)index;
    fd = connect_socket((unsigned short)strtoul(argv[2], NULL, 10));
    vitals_write_u32(connection, VITALS_CURL_EASY_OFFSET, (uint32_t)(uintptr_t)easy);
    vitals_write_u32(connection, VITALS_CURL_HOST_OFFSET, (uint32_t)(uintptr_t)hostname);
    vitals_write_u32(connection, VITALS_CURL_SOCKET_OFFSET + 4 * (unsigned int)index, (uint32_t)fd);
    vitals_write_u32(easy, VITALS_CURL_VERSION_OFFSET, 1);
    easy[VITALS_CURL_VERIFY_PEER_OFFSET] = strcmp(scenario, "peer-disabled") != 0 &&
        strcmp(scenario, "wrong-host-peer-disabled") != 0;
    easy[VITALS_CURL_VERIFY_HOST_OFFSET] = strcmp(scenario, "host-disabled") != 0;
    if (strncmp(scenario, "default-callback-", sizeof("default-callback-") - 1) == 0) {
        accepted_callback = easy + 2048;
        accepted_userdata = easy + 3072;
        vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_OFFSET,
            (uint32_t)(uintptr_t)accepted_callback);
        vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_DATA_OFFSET,
            (uint32_t)(uintptr_t)accepted_userdata);
        /* WebKit's request asks for the verify error itself */
        easy[3072 + VITALS_WEBKIT_SSL_REPORT_ERROR_OFFSET] = 1;
    }
#ifdef VITALS_BROWSER_MEMORY_TEST
    if (memory_case) vitals_memory_tracker_reset();
#endif
    assert(vitals_browser_init(&ops) == 0);
#ifdef VITALS_BROWSER_MEMORY_TEST
    if (memory_case) {
        memory_after_init = vitals_memory_tracker_snapshot();
        /* The TLS is libssl's, set up on the first connection: nothing is kept before it */
        assert(!memory_after_init.overflow);
    }
#endif
    vitals_browser_enable(1);
    if (strcmp(scenario, "custom-ca") == 0 || strcmp(scenario, "missing-ca") == 0 ||
        strcmp(scenario, "empty-ca") == 0) {
        char *ca = hostname + 2048;
        strcpy(ca, strcmp(scenario, "custom-ca") == 0 ? argv[1] : "/not-present/vitals-test-ca.pem");
        if (strcmp(scenario, "empty-ca") == 0) ca[0] = '\0';
        vitals_write_u32(easy, VITALS_CURL_CAFILE_OFFSET, (uint32_t)(uintptr_t)ca);
    }

    if (strcmp(scenario, "empty-ca") == 0) {
        done = 99;
        result = vitals_browser_connect(connection, index, 1, &done, &handled);
        assert(handled && !done && result == VITALS_CURLE_SSL_CACERT_BADFILE);
        goto shutdown;
    }

    if (strcmp(scenario, "legacy-callback") == 0) {
        vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_OFFSET, 1);
        done = 0;
        assert(vitals_browser_connect(connection, index, 1, &done, &handled) == 0 && !handled);
        assert(vitals_browser_connection_count() == 0);
        goto cleanup;
    }
    if (strcmp(scenario, "legacy-existing") == 0) {
        vitals_write_u32(connection, ssl_offset + VITALS_CURL_SSL_HANDLE_OFFSET, 1);
        done = 0;
        assert(vitals_browser_connect(connection, index, 1, &done, &handled) == 0 && !handled);
        assert(vitals_browser_connection_count() == 0);
        goto cleanup;
    }

    mock_send_eagain = 2;
    mock_recv_eagain = 2;
    deadline = sceKernelGetSystemTimeWide() + (strcmp(scenario, "timeout") == 0 ? 150000 : 10000000);
    if (strcmp(scenario, "cancel-handshake") == 0) {
        pthread_t thread;
        ConnectWorker worker = {.connection = connection, .index = index};
        assert(pthread_create(&thread, NULL, blocking_connect_worker, &worker) == 0);
        while (__atomic_load_n(&reads_waited, __ATOMIC_ACQUIRE) == 0) {
            assert(timeleft(easy, NULL, 1) > 0);
            usleep(1000);
        }
        assert(vitals_browser_destroy() != 0);
        assert(vitals_browser_close(connection, index, &handled) == 0 && handled);
        assert(pthread_join(thread, NULL) == 0);
        assert(worker.handled && !worker.done && worker.result == VITALS_CURLE_ABORTED_BY_CALLBACK);
        assert(vitals_browser_connection_count() == 0);
        goto cleanup;
    }
    do {
        done = 99;
        handled = 0;
        result = vitals_browser_connect(connection, index, (unsigned char)nonblocking, &done, &handled);
        assert(handled && (done == 0 || done == 1));
        if (result != 0 || done) break;
        assert(vitals_read_u32(connection, ssl_offset + VITALS_CURL_SSL_CONNECTING_OFFSET) >= 1);
        assert(++iterations < 10000);
        usleep(1000);
    } while (timeleft(easy, NULL, 1) >= 0);
    if (strcmp(scenario, "timeout") == 0) {
        assert(result == VITALS_CURLE_OPERATION_TIMEDOUT && !done);
        goto shutdown;
    }
    if (strcmp(scenario, "bad-record") == 0) {
        assert(result == VITALS_CURLE_SSL_CONNECT_ERROR && !done);
        goto shutdown;
    }
    if (strcmp(scenario, "missing-ca") == 0) {
        assert(result == VITALS_CURLE_SSL_CACERT_BADFILE && !done);
        goto shutdown;
    }
    if (strcmp(scenario, "untrusted") == 0 || strcmp(scenario, "wrong-host") == 0 ||
        strcmp(scenario, "default-callback-untrusted") == 0 ||
        strcmp(scenario, "default-callback-wrong-host") == 0 ||
        strcmp(scenario, "expired") == 0 || strcmp(scenario, "wrong-host-peer-disabled") == 0 ||
        strcmp(scenario, "sha1-wrong-host") == 0 || strcmp(scenario, "sha1-untrusted") == 0 ||
        strcmp(scenario, "sha1-expired") == 0 || strcmp(scenario, "self-signed-untrusted") == 0) {
        assert((result == VITALS_CURLE_SSL_CACERT || result == VITALS_CURLE_PEER_FAILED_VERIFICATION) && !done);
        assert(vitals_read_u32(easy, VITALS_CURL_VERIFY_RESULT_OFFSET) != 0);
        if (strcmp(scenario, "sha1-wrong-host") == 0)
            assert(vitals_read_u32(easy, VITALS_CURL_VERIFY_RESULT_OFFSET) == 62);
        if (strcmp(scenario, "sha1-untrusted") == 0 || strcmp(scenario, "self-signed-untrusted") == 0)
            assert(vitals_read_u32(easy, VITALS_CURL_VERIFY_RESULT_OFFSET) == 20);
        if (strcmp(scenario, "sha1-expired") == 0)
            assert(vitals_read_u32(easy, VITALS_CURL_VERIFY_RESULT_OFFSET) == 10);
        if (strncmp(scenario, "default-callback-", sizeof("default-callback-") - 1) == 0) {
            /* Reported to WebKit as the engine's TLS reports it: a chain record of the server's
             * certificate, and the verify error, so the browser asks the user */
            unsigned char *request = easy + 3072;
            const uint32_t *record = (const uint32_t *)(uintptr_t)vitals_read_u32(request,
                VITALS_WEBKIT_SSL_FAILED_CHAIN_OFFSET);
            const uint32_t *node, *entry;
            assert(record != NULL && ((const uint8_t *)record)[4] == 1 && record[0] == 0 && record[4] == 1);
            node = (const uint32_t *)(uintptr_t)record[2];
            assert(node != NULL && record[3] == record[2] && node[1] == 0);
            entry = (const uint32_t *)(uintptr_t)node[0];
            assert(entry != NULL && entry[0] != 0 && entry[1] == 0 && entry[2] == 0);
            assert(certificates_made == 1 && certificates_freed == 0);
            assert(vitals_read_u32(request, VITALS_WEBKIT_SSL_ERROR_OFFSET) ==
                vitals_read_u32(easy, VITALS_CURL_VERIFY_RESULT_OFFSET));
            /* The retry WebKit makes once the user says yes, verification off, stays here */
            assert(vitals_browser_close(connection, index, &handled) == 0 && handled);
            easy[VITALS_CURL_VERIFY_PEER_OFFSET] = 0;
            easy[VITALS_CURL_VERIFY_HOST_OFFSET] = 0;
            done = 99;
            result = vitals_browser_connect(connection, index, 1, &done, &handled);
            assert(handled && result != VITALS_CURLE_SSL_CACERT &&
                result != VITALS_CURLE_PEER_FAILED_VERIFICATION);
            /* WebKit frees the record with its request; nothing was freed before */
            assert(record_frees == 0);
            goto shutdown;
        }
        if (strcmp(scenario, "wrong-host") == 0 || strcmp(scenario, "expired") == 0) {
            /* The browser's own retry, with verification off, gets the same error and never
             * reaches Sony's TLS; other hosts still can */
            const int rejected = result;
            assert(vitals_browser_close(connection, index, &handled) == 0 && handled);
            easy[VITALS_CURL_VERIFY_PEER_OFFSET] = 0;
            easy[VITALS_CURL_VERIFY_HOST_OFFSET] = 0;
            vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_OFFSET, 1);
            assert(vitals_browser_connect(connection, index, 1, &done, &handled) == rejected && handled);
            vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_OFFSET, 0);
            assert(vitals_browser_connect(connection, index, 1, &done, &handled) == rejected && handled);
            assert(vitals_browser_connection_count() == 0);
            for (char *c = hostname; *c != '\0'; ++c) if (*c >= 'a' && *c <= 'z') *c -= 'a' - 'A';
            assert(vitals_browser_connect(connection, index, 1, &done, &handled) == rejected && handled);
            strcpy(hostname, "other.invalid");
            vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_OFFSET, 1);
            assert(vitals_browser_connect(connection, index, 1, &done, &handled) == 0 && !handled);
            assert(vitals_browser_connection_count() == 0);
            goto cleanup;
        }
        goto shutdown;
    }
    if (result != 0 || !done) {
        fprintf(stderr, "browser handshake: code=%d done=%u\n", result, done);
        abort();
    }
    assert(vitals_browser_connection_count() == 1);
#ifdef VITALS_BROWSER_MEMORY_TEST
    if (memory_case) {
        memory_after_active = vitals_memory_tracker_snapshot();
        assert(!memory_after_active.overflow);
        assert(memory_after_active.current_bytes > memory_after_init.current_bytes);
        assert(memory_after_active.live_allocations > memory_after_init.live_allocations);
    }
#endif
    if (index == 0) {
        int alive = vitals_browser_check(connection, &handled);
        assert(handled && alive != 0);
    }
    assert(vitals_browser_recv(connection, index, NULL, 0, &error) == 0 && error == 0);
    assert(vitals_browser_send(connection, index, NULL, 0, &error) == 0 && error == 0);
    assert(vitals_browser_recv(connection, index, NULL, 1, &error) == -1 && error == VITALS_CURLE_RECV_ERROR);
    assert(vitals_browser_send(connection, index, NULL, 1, &error) == -1 && error == VITALS_CURLE_SEND_ERROR);
    assert(vitals_read_u32(connection, ssl_offset + VITALS_CURL_SSL_STATE_OFFSET) == 2);
    assert(vitals_read_u32(connection, ssl_offset + VITALS_CURL_SSL_HANDLE_OFFSET) == 0);
    assert(vitals_read_u32(connection, ssl_offset + VITALS_CURL_SSL_CONTEXT_OFFSET) == 0);
    assert(vitals_read_u32(connection, VITALS_CURL_RECV_OFFSET + 4 * (unsigned int)index) ==
        (uint32_t)(uintptr_t)vitals_browser_recv);
    assert(vitals_read_u32(connection, VITALS_CURL_SEND_OFFSET + 4 * (unsigned int)index) ==
        (uint32_t)(uintptr_t)vitals_browser_send);
    assert(vitals_browser_connect(connection, index, 1, &done, &handled) == 0 && handled && done);
    if (strcmp(scenario, "write-retry") == 0 || strcmp(scenario, "changed-write") == 0) {
        char relocated[sizeof(query)];
        strcpy(relocated, query);
        mock_send_eagain = 1;
        result = vitals_browser_send(connection, index, query, sizeof(query) - 1, &error);
        assert(result == -1 && error == VITALS_CURLE_AGAIN);
        if (strcmp(scenario, "changed-write") == 0) {
            relocated[0] = 'P';
            assert(vitals_browser_send(connection, index, relocated, sizeof(query) - 1, &error) == -1);
            assert(error == VITALS_CURLE_SEND_ERROR);
            goto shutdown;
        }
        result = vitals_browser_send(connection, index, relocated, sizeof(query) - 1, &error);
        assert(result == (int)sizeof(query) - 1 && error == 0);
        sent = (size_t)result;
    }
    while (sent < sizeof(query) - 1) {
        result = vitals_browser_send(connection, index, query + sent,
            (unsigned int)(sizeof(query) - 1 - sent), &error);
        if (result > 0) { sent += (size_t)result; continue; }
        assert(result == -1 && error == VITALS_CURLE_AGAIN);
        assert(timeleft(easy, NULL, 1) > 0);
        usleep(1000);
    }
    for (;;) {
        if (index == 0) {
            int alive = vitals_browser_check(connection, &handled);
            assert(handled && alive >= -1 && alive <= 1);
        }
        result = vitals_browser_recv(connection, index, response + used,
            (unsigned int)(sizeof(response) - used), &error);
        if (result > 0) {
            used += (size_t)result;
            assert(used <= 5000);
            (void)vitals_browser_pending(connection, index, &handled);
            assert(handled);
            continue;
        }
        if (result == -1 && error == VITALS_CURLE_AGAIN) {
            assert(timeleft(easy, NULL, 1) > 0);
            usleep(1000);
            continue;
        }
        if (strcmp(scenario, "abrupt") == 0) assert(result == -1 && error == VITALS_CURLE_RECV_ERROR);
        else assert(result == 0 && error == 0);
        break;
    }
    assert(used == 5000);
    for (size_t i = 0; i < used; ++i) assert(response[i] == (unsigned char)(i % 251));
    assert(waits > 0 && writes_waited > 0 && reads_waited > 0);
shutdown:
    assert(vitals_browser_close(connection, index, &handled) == 0 && handled);
    assert(vitals_browser_connection_count() == 0);
#ifdef VITALS_BROWSER_MEMORY_TEST
    if (memory_case) {
        memory_after_close = vitals_memory_tracker_snapshot();
        assert(!memory_after_close.overflow);
        assert(memory_after_close.current_bytes < memory_after_active.current_bytes);
        assert(memory_after_close.live_allocations < memory_after_active.live_allocations);
    }
#endif
    assert(vitals_browser_close(connection, index, &handled) == 0);
cleanup:
    close(fd);
    assert(vitals_browser_destroy() == 0);
#ifdef VITALS_BROWSER_MEMORY_TEST
    if (memory_case) {
        /* libssl outlives the provider in a process; ended here, everything is given back */
        assert(sceSslTerm() == 0);
        memory_after_destroy = vitals_memory_tracker_snapshot();
        assert(!memory_after_destroy.overflow);
        assert(memory_after_destroy.current_bytes == 0);
        assert(memory_after_destroy.live_allocations == 0);
        assert(vitals_browser_init(&ops) == 0);
        assert(vitals_browser_destroy() == 0);
        memory_after_destroy = vitals_memory_tracker_snapshot();
        assert(!memory_after_destroy.overflow);
        assert(memory_after_destroy.current_bytes == 0);
        assert(memory_after_destroy.live_allocations == 0);
        printf("browser memory: init=%zu active=%zu retained=%zu peak=%zu init_allocs=%zu active_allocs=%zu retained_allocs=%zu peak_allocs=%zu total_allocs=%zu\n",
            memory_after_init.current_bytes, memory_after_active.current_bytes,
            memory_after_close.current_bytes, memory_after_close.peak_bytes,
            memory_after_init.live_allocations, memory_after_active.live_allocations,
            memory_after_close.live_allocations, memory_after_close.peak_allocations,
            memory_after_close.total_allocations);
    }
#endif
    assert(munmap(arena, 65536) == 0);
    printf("browser backend: %s %s PASS\n", scenario, argv[4]);
    return 0;
}
