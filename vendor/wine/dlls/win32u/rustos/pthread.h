/*
 * RustOS: win32u's unix-library code is built as a PE, where there is no
 * libpthread. This header supplies the few pthread entry points the code uses,
 * on top of ntdll's SRW locks. Every mutex is recursive (a superset of what the
 * unix code asks for), and a rwlock is a recursive mutex.
 */
#ifndef RUSTOS_WIN32U_PTHREAD_H
#define RUSTOS_WIN32U_PTHREAD_H

#include <stdarg.h>
#include "ntstatus.h"
#define WIN32_NO_STATUS
#include "windef.h"
#include "winbase.h"
#include "winternl.h"

typedef struct
{
    RTL_SRWLOCK lock;
    volatile ULONG owner;
    ULONG depth;
} pthread_mutex_t;
typedef pthread_mutex_t pthread_rwlock_t;
typedef int pthread_mutexattr_t;
typedef LONG pthread_once_t;

#define PTHREAD_MUTEX_INITIALIZER { SRWLOCK_INIT, 0, 0 }
#define PTHREAD_RWLOCK_INITIALIZER PTHREAD_MUTEX_INITIALIZER
#define PTHREAD_ONCE_INIT 0
#define PTHREAD_MUTEX_RECURSIVE 1

static inline int pthread_mutexattr_init( pthread_mutexattr_t *a ) { *a = 0; return 0; }
static inline int pthread_mutexattr_destroy( pthread_mutexattr_t *a ) { return 0; }
static inline int pthread_mutexattr_settype( pthread_mutexattr_t *a, int type ) { *a = type; return 0; }

static inline int pthread_mutex_init( pthread_mutex_t *m, const pthread_mutexattr_t *a )
{
    m->lock = (RTL_SRWLOCK)SRWLOCK_INIT;
    m->owner = 0;
    m->depth = 0;
    return 0;
}
static inline int pthread_mutex_destroy( pthread_mutex_t *m ) { return 0; }

static inline int pthread_mutex_lock( pthread_mutex_t *m )
{
    ULONG self = HandleToULong( NtCurrentTeb()->ClientId.UniqueThread );
    if (m->owner == self) { m->depth++; return 0; }
    RtlAcquireSRWLockExclusive( &m->lock );
    m->owner = self;
    m->depth = 1;
    return 0;
}

static inline int pthread_mutex_unlock( pthread_mutex_t *m )
{
    if (--m->depth) return 0;
    m->owner = 0;
    RtlReleaseSRWLockExclusive( &m->lock );
    return 0;
}

static inline int pthread_rwlock_init( pthread_rwlock_t *l, const void *a ) { return pthread_mutex_init( l, NULL ); }
static inline int pthread_rwlock_destroy( pthread_rwlock_t *l ) { return 0; }
static inline int pthread_rwlock_rdlock( pthread_rwlock_t *l ) { return pthread_mutex_lock( l ); }
static inline int pthread_rwlock_wrlock( pthread_rwlock_t *l ) { return pthread_mutex_lock( l ); }
static inline int pthread_rwlock_unlock( pthread_rwlock_t *l ) { return pthread_mutex_unlock( l ); }

static inline int pthread_once( pthread_once_t *once, void (*init)(void) )
{
    /* 0 = not run, 1 = running, 2 = done */
    if (InterlockedCompareExchange( once, 1, 0 ) == 0)
    {
        init();
        InterlockedExchange( once, 2 );
    }
    else while (*once != 2) YieldProcessor();
    return 0;
}

#endif
