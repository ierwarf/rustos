/*
 * RustOS: services win32u's unix-library code expects from the unix ntdll and
 * libc when it is linked into a PE and run in-process.
 *
 * - C library: the PE has no libc, so the few functions it uses are built on
 *   the process heap. File access (fopen, FreeType font mapping, sysfs) is not
 *   available and reports failure.
 * - ntdll private helpers (ntdll_*, PsGetCurrent*Id): thin wrappers over public
 *   Rtl/Nt calls.
 * - Server helpers that only the unix ntdll had: wine_server_alloc_object_attributes.
 *
 * See docs/ai/abi/winsrvd.md.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#include "ntstatus.h"
#define WIN32_NO_STATUS
#include "windef.h"
#include "winbase.h"
#include "winternl.h"
#include "wine/server.h"

void *malloc( size_t size )
{
    return RtlAllocateHeap( GetProcessHeap(), 0, size ? size : 1 );
}

void *calloc( size_t count, size_t size )
{
    SIZE_T total;

    if (size && count > ((SIZE_T)-1) / size) return NULL;
    total = count * size;
    return RtlAllocateHeap( GetProcessHeap(), HEAP_ZERO_MEMORY, total ? total : 1 );
}

void *realloc( void *ptr, size_t size )
{
    if (!ptr) return malloc( size );
    if (!size) { RtlFreeHeap( GetProcessHeap(), 0, ptr ); return NULL; }
    return RtlReAllocateHeap( GetProcessHeap(), 0, ptr, size );
}

void free( void *ptr )
{
    if (ptr) RtlFreeHeap( GetProcessHeap(), 0, ptr );
}

char *_strdup( const char *str )
{
    size_t len = strlen( str ) + 1;
    char *copy = malloc( len );

    if (copy) memcpy( copy, str, len );
    return copy;
}

void _assert( const char *message, const char *file, unsigned line )
{
    RtlRaiseStatus( STATUS_ASSERTION_FAILURE );
}

double _hypot( double x, double y )
{
    return __builtin_sqrt( x * x + y * y );
}

/* No filesystem access from win32u: font files and sysfs are not read. */
FILE *fopen( const char *name, const char *mode ) { return NULL; }
int fclose( FILE *file ) { return -1; }
int fscanf( FILE *file, const char *format, ... ) { return -1; }
int _close( int fd ) { return -1; }

NTSTATUS ntdll_get_unix_file_name( const WCHAR *dos, char **unix_name, UINT disposition )
{
    return STATUS_NOT_SUPPORTED;
}

NTSTATUS ntdll_get_dos_file_name( const char *unix_name, WCHAR **dos, UINT disposition )
{
    return STATUS_NOT_SUPPORTED;
}

const WCHAR *ntdll_get_build_dir(void) { return NULL; }
const WCHAR *ntdll_get_data_dir(void) { return NULL; }

DWORD ntdll_wcstoumbs( const WCHAR *src, DWORD srclen, char *dst, DWORD dstlen, BOOL strict )
{
    ULONG len;

    if (RtlUnicodeToUTF8N( dst, dstlen, &len, src, srclen * sizeof(WCHAR) )) return -1;
    return len;
}

int ntdll_wcsicmp( const WCHAR *s1, const WCHAR *s2 )
{
    int ret;

    for (;;)
    {
        WCHAR c1 = RtlUpcaseUnicodeChar( *s1 ), c2 = RtlUpcaseUnicodeChar( *s2 );
        if ((ret = c1 - c2) || !c1) return ret;
        s1++;
        s2++;
    }
}

int ntdll_wcsnicmp( const WCHAR *s1, const WCHAR *s2, int n )
{
    int ret = 0;

    for (; n > 0; n--, s1++, s2++)
    {
        WCHAR c1 = RtlUpcaseUnicodeChar( *s1 ), c2 = RtlUpcaseUnicodeChar( *s2 );
        if ((ret = c1 - c2) || !c1) break;
    }
    return ret;
}

HANDLE WINAPI PsGetCurrentThreadId(void) { return NtCurrentTeb()->ClientId.UniqueThread; }
HANDLE WINAPI PsGetCurrentProcessId(void) { return NtCurrentTeb()->ClientId.UniqueProcess; }

/* The security descriptor part of an object attributes request is not carried:
 * winsrvd's objects (winstations, desktops) take their access from the creating
 * process, so a descriptor is refused rather than silently dropped. */
unsigned int wine_server_alloc_object_attributes( const OBJECT_ATTRIBUTES *attr,
                                                  struct object_attributes **ret, data_size_t *ret_len )
{
    unsigned int len = sizeof(**ret);

    *ret = NULL;
    *ret_len = 0;
    if (!attr) return STATUS_SUCCESS;
    if (attr->Length != sizeof(*attr)) return STATUS_INVALID_PARAMETER;
    if (attr->SecurityDescriptor) return STATUS_NOT_SUPPORTED;
    if (attr->ObjectName) len += attr->ObjectName->Length;
    len = (len + 3) & ~3;
    if (!(*ret = calloc( 1, len ))) return STATUS_NO_MEMORY;
    (*ret)->rootdir = wine_server_obj_handle( attr->RootDirectory );
    (*ret)->attributes = attr->Attributes;
    (*ret)->sd_len = 0;
    if (attr->ObjectName)
    {
        (*ret)->name_len = attr->ObjectName->Length;
        memcpy( *ret + 1, attr->ObjectName->Buffer, attr->ObjectName->Length );
    }
    *ret_len = len;
    return STATUS_SUCCESS;
}

/* Passing a file descriptor to the server is only used by D3DKMT shared
 * resources, whose server requests winsrvd refuses. */
void wine_server_send_fd( int fd ) {}

/* libwinecrt0's exception support (needed by __TRY) pulls RtlUnwind after the
 * ntdll import library was already scanned; force the import here. */
void *rustos_force_rtlunwind = RtlUnwind;

void sincos( double x, double *s, double *c )
{
    *s = sin( x );
    *c = cos( x );
}

float roundf( float x )
{
    if (!(x < 8388608.0f && x > -8388608.0f)) return x;  /* integral or NaN */
    return (float)(long long)(x + (x < 0 ? -0.5f : 0.5f));
}

double round( double x )
{
    if (!(x < 4503599627370496.0 && x > -4503599627370496.0)) return x;  /* integral or NaN */
    return (double)(long long)(x + (x < 0 ? -0.5 : 0.5));
}
