/* realtime.dll - network time (SNTP), clock offset and time-step helpers */
#include "wa_crypto.h"
#include <string.h>
#include <math.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <sys/socket.h>
#include <netdb.h>
#include <unistd.h>
#include <sys/time.h>
#include <poll.h>
#endif

static double g_offset = 0.0;

WA_API int rt_version(void) { return 300; }

static double sys_now(void) {
#ifdef _WIN32
    FILETIME ft; ULARGE_INTEGER u;
    GetSystemTimePreciseAsFileTime(&ft); u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime;
    return (double)(u.QuadPart - 116444736000000000ULL) / 1e7;
#else
    struct timeval tv; gettimeofday(&tv, NULL); return tv.tv_sec + tv.tv_usec / 1e6;
#endif
}

WA_API void   rt_set_offset(double s) { g_offset = s; }
WA_API double rt_get_offset(void) { return g_offset; }
WA_API double rt_now(void) { return sys_now() + g_offset; }
WA_API long long rt_counter(int period) { return period > 0 ? (long long)floor(rt_now() / period) : -1; }
WA_API double rt_remaining(int period) { double t = rt_now(); return period > 0 ? period - fmod(t, (double)period) : 0.0; }

/* SNTP query. On success returns 0 and stores seconds to ADD to the local clock. */
WA_API int rt_ntp_offset(const char *host, int timeout_ms, double *offset_out) {
    struct addrinfo hints, *res = NULL; uint8_t pkt[48]; double t0, t3, server; uint32_t secs, frac; int rc = -1;
#ifdef _WIN32
    SOCKET s; WSADATA wd; DWORD to = (DWORD)timeout_ms;
    if (WSAStartup(MAKEWORD(2, 2), &wd)) return -1;
#else
    int s; struct pollfd pf;
#endif
    if (!host || !offset_out) return -2;
    memset(&hints, 0, sizeof hints); hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, "123", &hints, &res) != 0 || !res) { rc = -3; goto done; }
    s = socket(res->ai_family, SOCK_DGRAM, 0);
#ifdef _WIN32
    if (s == INVALID_SOCKET) { rc = -4; goto done; }
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof to);
#else
    if (s < 0) { rc = -4; goto done; }
#endif
    memset(pkt, 0, sizeof pkt); pkt[0] = 0x1B;
    t0 = sys_now();
    if (sendto(s, (const char *)pkt, 48, 0, res->ai_addr, (int)res->ai_addrlen) != 48) { rc = -5; goto close; }
#ifndef _WIN32
    pf.fd = s; pf.events = POLLIN;
    if (poll(&pf, 1, timeout_ms) <= 0) { rc = -6; goto close; }
#endif
    if (recv(s, (char *)pkt, 48, 0) < 48) { rc = -6; goto close; }
    t3 = sys_now();
    secs = ((uint32_t)pkt[40] << 24) | ((uint32_t)pkt[41] << 16) | ((uint32_t)pkt[42] << 8) | pkt[43];
    frac = ((uint32_t)pkt[44] << 24) | ((uint32_t)pkt[45] << 16) | ((uint32_t)pkt[46] << 8) | pkt[47];
    if (secs == 0) { rc = -7; goto close; }
    server = ((double)secs - 2208988800.0) + (double)frac / 4294967296.0;
    *offset_out = server - (t0 + t3) / 2.0;
    rc = 0;
close:
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
done:
    if (res) freeaddrinfo(res);
#ifdef _WIN32
    WSACleanup();
#endif
    return rc;
}
