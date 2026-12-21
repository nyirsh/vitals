/* vitals_dns.prx: the user half of the PSP's DNS rules. vitals-boot (../vitals-boot/dns.c) loads it
 * when Sony's resolver starts and points the resolver's sceNetInetSendto and sceNetInetRecvfrom at
 * these two. Each DNS message goes to vitals-boot, where the rules are (vitalsDnsQuery,
 * vitalsDnsAnswer: system calls): a query on its way to a server's port 53 can come back renamed,
 * and an answer comes back rewritten. Everything else passes as it was */

#include <pspkernel.h>
#include <pspnet_inet.h>
#include <netinet/in.h>
#include <stddef.h>

PSP_MODULE_INFO("vitals_dns", 0, 1, 0);
PSP_NO_CREATE_MAIN_THREAD();

#define DNS_PORT 53
#define DNS_MESSAGE_MAX 512
/* A DNS query: a 12-byte header, at least a one-letter name, and its type and class */
#define DNS_MESSAGE_MIN 17

/* vitals-boot's (imports.S) */
int vitalsDnsQuery(int socket, const void *message, unsigned int length, void *out, unsigned int capacity);
int vitalsDnsAnswer(int socket, void *buffer, unsigned int length, unsigned int capacity);

int vitalsDnsSendto(int socket, const void *message, size_t length, int flags, const struct sockaddr *to,
                    socklen_t to_length)
{
	const struct sockaddr_in *server = (const struct sockaddr_in *)to;
	if (to != NULL && to_length >= sizeof(*server) && server->sin_port == htons(DNS_PORT) &&
	    length >= DNS_MESSAGE_MIN && length <= DNS_MESSAGE_MAX) {
		unsigned char renamed[DNS_MESSAGE_MAX];
		int size = vitalsDnsQuery(socket, message, length, renamed, sizeof(renamed));
		if (size > 0) {
			/* The resolver checks it sent what it gave */
			int sent = sceNetInetSendto(socket, renamed, (size_t)size, flags, to, to_length);
			return sent == size ? (int)length : sent;
		}
	}
	return sceNetInetSendto(socket, message, length, flags, to, to_length);
}

int vitalsDnsRecvfrom(int socket, void *buffer, size_t length, int flags, struct sockaddr *from, socklen_t *from_length)
{
	int received = sceNetInetRecvfrom(socket, buffer, length, flags, from, from_length);
	if (received >= DNS_MESSAGE_MIN && buffer != NULL) {
		int size = vitalsDnsAnswer(socket, buffer, (unsigned)received,
		                           length < DNS_MESSAGE_MAX ? (unsigned)length : DNS_MESSAGE_MAX);
		if (size > 0)
			received = size;
	}
	return received;
}

int module_start(SceSize args, void *argp)
{
	(void)args, (void)argp;
	return 0;
}

int module_stop(SceSize args, void *argp)
{
	(void)args, (void)argp;
	return 0;
}
