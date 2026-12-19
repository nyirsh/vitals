#ifndef VITALS_THREADING_ALT_H
#define VITALS_THREADING_ALT_H
/* TF-PSA-Crypto's mutexes and condition variables on the PSP (../src/platform_psp.c): a mutex is a
 * semaphore of one; the PSP has no condition variables, so one is a semaphore its waiters sleep on,
 * counted under the mutex */
typedef struct
{
    int uid;
} mbedtls_platform_mutex_t;
typedef struct
{
    int uid;
    int waiters;
} mbedtls_platform_condition_variable_t;
#endif
