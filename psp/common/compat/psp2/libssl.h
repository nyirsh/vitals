/* The Vita's <psp2/libssl.h>, as far as the Vita's vitals-ssl sources (psv/vitals-ssl/src) use it,
 * for the PSP's build of them */
#ifndef VITALS_PSP_COMPAT_LIBSSL_H
#define VITALS_PSP_COMPAT_LIBSSL_H
typedef struct SceSslMemoryPoolStats {
    unsigned int poolSize;
    unsigned int maxInuseSize;
    unsigned int currentInuseSize;
    int reserved;
} SceSslMemoryPoolStats;
int sceSslInit(unsigned int poolSize);
int sceSslTerm(void);
int sceSslGetMemoryPoolStats(SceSslMemoryPoolStats *currentStat);
#endif
