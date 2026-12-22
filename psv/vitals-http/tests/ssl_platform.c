#include "vh.h"

#include "vitals/log.h"
#include "vs.h"
#include "ca_index.h"

extern const char *vh_test_ca_path;

/* The host tests build vitals-ssl into vitals-http, as a host can't import the libssl module:
 * its platform is the tests' vitals-http platform. Its lock is vitals-http's (recursive), its pool
 * only counted (the system's allocator serves), its handshake thread one of vitals-http's, and
 * its connections run over vitals-http's transport (vitalsSslBioNew) or the tests' sockets */

void vs_lock(void)
{
    vh_lock();
}

void vs_unlock(void)
{
    vh_unlock();
}

int vs_platform_heap_create(unsigned int size)
{
    (void)size;
    return 0;
}

void vs_platform_heap_destroy(void)
{
}

void vs_platform_heap_stats(unsigned int *capacity, unsigned int *peak, unsigned int *used)
{
    *capacity = *peak = *used = 0;
}

void vs_platform_clear_net_errno(void)
{
}

int vs_platform_socket_close(int fd)
{
    (void)fd;
    return 0;
}

/* Four decimal numbers up to 255, dot-separated, nothing else, as sceNetInetPton takes them */
int vs_platform_parse_ipv4(const char *host, unsigned char address[4])
{
    for (int part = 0; part < 4; ++part) {
        unsigned int value = 0, digits = 0;
        while (*host >= '0' && *host <= '9' && digits < 4) {
            value = value * 10u + (unsigned int)(*host++ - '0');
            ++digits;
        }
        if (digits == 0 || digits > 3 || value > 255)
            return 0;
        address[part] = (unsigned char)value;
        if (part < 3 && *host++ != '.')
            return 0;
    }
    return *host == '\0';
}

typedef struct VhSslRun {
    void (*function)(void *);
    void *argument;
    int done;
} VhSslRun;

static void run_thread(void *context)
{
    VhSslRun *run = context;
    run->function(run->argument);
    /* The caller's frame holds run: once done is seen, it may be gone */
    vh_lock();
    run->done = 1;
    vh_platform_notify();
    vh_unlock();
}

/* As vitals-http's handshakes ran: on a thread of its own, with a known stack, as an app may call
 * from a thread whose stack is too small for one */
int vs_platform_run_on_large_stack(void (*function)(void *), void *argument)
{
    VhSslRun run = {function, argument, 0};
    if (vh_platform_thread(run_thread, &run) < 0) {
        VITALS_LOG("handshake thread not started: on the caller's");
        function(argument);
        return 0;
    }
    for (;;) {
        unsigned int generation = vh_platform_generation();
        vh_lock();
        int done = run.done;
        vh_unlock();
        if (done)
            return 0;
        vh_platform_wait(generation, -1);
    }
}

/* The tests' store is a file of their own, where the console's kernel plugin reads vitals' */
int vs_platform_ca_read(void *context, uint32_t offset, void *buffer, uint32_t size)
{
    (void)context;
    if (vh_test_ca_path == NULL)
        return -1;
    return vitals_ca_file_read((void *)vh_test_ca_path, offset, buffer, size);
}

/* No saved index here: the tests' store is scanned whole */
int vs_platform_ca_saved_read(void *context, uint32_t offset, void *buffer, uint32_t size)
{
    (void)context;
    (void)offset;
    (void)buffer;
    (void)size;
    return -1;
}

/* The tests' TLS switches (VITALS_TLS_OPTION_*), which they set before sceSslInit */
int vs_test_tls_options;

int vs_platform_tls_options(void)
{
    return vs_test_tls_options;
}

/* Only the CA store's lookups by name use it (Sony's libhttp's verify callback), which vitals-http
 * doesn't make */
unsigned int vs_platform_thread_id(void)
{
    return 0;
}

/* As the Vita's libhttp lays out its check's argument: the flags, then the host name */
uintptr_t vs_platform_verify_flags(const void *callback, const void *argument)
{
    (void)callback;
    return argument != NULL ? (uintptr_t)((const void *const *)argument)[0] : 0;
}

const char *vs_platform_verify_host(const void *callback, const void *argument)
{
    (void)callback;
    return argument != NULL ? ((const char *const *)argument)[1] : NULL;
}
