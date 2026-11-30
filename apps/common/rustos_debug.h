/* Reliable diagnostic output for C apps.
 *
 * SYS_RUSTOS_DEBUG_PRINT is a bounded, nonblocking transport: when the kernel
 * debug sink is busy it accepts only a prefix (or returns EAGAIN) and never
 * acknowledges refused bytes. A caller that ignores the result silently loses
 * the line, and the KVM acceptance markers are read from that sink. Retry the
 * unaccepted suffix after a real sleep: the sink drains at serial speed, so
 * a bare yield returns before any space exists. The sink publishes no space
 * notification, so this is a bounded backoff; the remainder is abandoned after
 * RUSTOS_DEBUG_ATTEMPTS sleeps of RUSTOS_DEBUG_BACKOFF_NS.
 */
#ifndef RUSTOS_APPS_DEBUG_H
#define RUSTOS_APPS_DEBUG_H

#include <errno.h>
#include <stddef.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_RUSTOS_DEBUG_PRINT
#define SYS_RUSTOS_DEBUG_PRINT 0x52550001UL
#endif

#define RUSTOS_DEBUG_ATTEMPTS 200
#define RUSTOS_DEBUG_BACKOFF_NS 2000000L

static inline size_t rustos_debug_write(const void *bytes, size_t len) {
    const char *cursor = (const char *)bytes;
    size_t written = 0;
    int refusals = 0;
    while (written < len) {
        long result = syscall(SYS_RUSTOS_DEBUG_PRINT, cursor + written, (unsigned long)(len - written));
        if (result > 0 && (size_t)result <= len - written) {
            written += (size_t)result;
            continue;
        }
        if (result >= 0 || errno != EAGAIN || refusals == RUSTOS_DEBUG_ATTEMPTS) {
            break;
        }
        refusals++;
        /* timing(backoff): the debug sink is full and signals no space; at most
         * RUSTOS_DEBUG_ATTEMPTS sleeps (about 400 ms) per record. */
        struct timespec pause = { 0, RUSTOS_DEBUG_BACKOFF_NS };
        nanosleep(&pause, NULL);
    }
    return written;
}

#endif
