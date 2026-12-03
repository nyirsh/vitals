#ifndef VITALS_LOCK_STATS_H
#define VITALS_LOCK_STATS_H

/* libssl's locks (pool.c, crypto_platform.c). The pool's is held for one heap call at a time, and
 * Mbed TLS allocates thousands of times a handshake (mostly growing its big numbers), so a thread
 * that finds it taken spins on it for a while before sleeping on it: in lv2, a sleep and its
 * wakeup cost far more than the wait. With the handshakes' compute slots (vs.h), only as many
 * threads as the PPU has run handshakes, so the holder is usually running on the other hardware
 * thread: 8 handshakes at once took 215 ms with the spin, 280 ms without (tests/http-burst, in
 * RPCS3). Debug builds count, for each kind, the locks taken, those still taken after the spin,
 * and the time slept on them, logged by cellSslEnd */

#include <sys/synchronization.h>

typedef enum { VITALS_LOCK_POOL, VITALS_LOCK_CRYPTO, VITALS_LOCK_KINDS } VitalsLockKind;

/* Tries before sleeping: each a few dozen cycles, with the hardware thread's priority lowered
 * meanwhile so that the other one (maybe the holder) runs; well past a heap call's length */
#define VITALS_LOCK_SPINS 200

static inline int vitals_lock_spin(sys_lwmutex_t *lock, int spins)
{
	for (int i = 0; i < spins; ++i) {
		if (sys_lwmutex_trylock(lock) == 0)
			return 1;
		/* The Cell's SMT priority hints: low, then back to medium */
		__asm__ volatile("or 1,1,1\n\tor 2,2,2" ::: "memory");
	}
	return 0;
}

#if VITALS_DEBUG >= 1
int vitals_lock_counted(sys_lwmutex_t *lock, VitalsLockKind kind, int spins);
void vitals_lock_report(void);
#else
static inline int vitals_lock_counted(sys_lwmutex_t *lock, VitalsLockKind kind, int spins)
{
	(void)kind;
	return vitals_lock_spin(lock, spins) ? 0 : sys_lwmutex_lock(lock, 0);
}
static inline void vitals_lock_report(void)
{
}
#endif

#endif
