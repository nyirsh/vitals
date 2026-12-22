#ifndef VITALS_PSP_BOOT_DNS_H
#define VITALS_PSP_BOOT_DNS_H

#include <psptypes.h>

/* The DNS rules (dns.c): the engine, its two system calls for vitals_dns.prx, and the hook put in
 * place when Sony's resolver starts */

typedef u32 (*FindImport)(const char *mod_name, const char *library, u32 nid);
/* A line of up to four parts (NULL for none past the first) in the plugin's log */
typedef void (*DnsLog)(const char *a, const char *b, const char *c, const char *d);

/* storage: where vitals' files are (vitals/storage.h) */
void dns_start(FindImport find_import, DnsLog log, int storage);

/* VitalsDns, for vitals_dns.prx (exports.exp). A DNS message the resolver sends on socket: when it's
 * a query the rules rename, the query to send instead in out and its size, else 0 */
int vitalsDnsQuery(int socket, const void *message, unsigned int length, void *out, unsigned int capacity);
/* A message the resolver received on socket (length bytes of capacity): when it's the answer to a
 * query the rules apply to, it's rewritten in place and its new size returned, else 0 */
int vitalsDnsAnswer(int socket, void *buffer, unsigned int length, unsigned int capacity);

#endif
