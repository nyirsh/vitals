/* The Vita's SceNet calls the Vita's vitals-ssl sources make (psv/vitals-ssl/src/connection.c), as
 * the PSP's sceNetInet: the Vita's return a negative SceNet error (0x80410100 + errno) where the
 * PSP's return -1 and keep the errno, BSD's but for EAGAIN, which is 11 on the PSP and 35 in the
 * Vita's codes */
#ifndef VITALS_PSP_COMPAT_NET_H
#define VITALS_PSP_COMPAT_NET_H
#include <pspnet_inet.h>
#include <stddef.h>

#define VITALS_PSP_NET_EAGAIN 11
#define VITALS_VITA_NET_EAGAIN 35

static inline int vitals_psp_net_result(int result)
{
    if (result >= 0)
        return result;
    int error = sceNetInetGetErrno();
    if (error == VITALS_PSP_NET_EAGAIN)
        error = VITALS_VITA_NET_EAGAIN;
    return (int)(0x80410100u | ((unsigned int)error & 0xFFu));
}

static inline int sceNetSend(int fd, const void *data, unsigned int size, int flags)
{
    return vitals_psp_net_result(sceNetInetSend(fd, data, size, flags));
}

static inline int sceNetRecv(int fd, void *data, unsigned int size, int flags)
{
    return vitals_psp_net_result(sceNetInetRecv(fd, data, size, flags));
}
#endif
