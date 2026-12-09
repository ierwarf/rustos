/* RustOS: win32u builds as a PE, so none of the unix configure results apply. */
#ifndef RUSTOS_WIN32U_CONFIG_H
#define RUSTOS_WIN32U_CONFIG_H

#define HAVE_FT2BUILD_H 1
#define SONAME_LIBFREETYPE "static"
#ifndef FT_CONFIG_MODULES_H
#define FT_CONFIG_MODULES_H <ftmodule.h>
#endif
#ifndef FT_CONFIG_STANDARD_LIBRARY_H
#define FT_CONFIG_STANDARD_LIBRARY_H <ftstdlib.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

static inline int asprintf( char **out, const char *format, ... )
{
    va_list args;
    int len;
    char *buffer;

    va_start( args, format );
    len = vsnprintf( NULL, 0, format, args );
    va_end( args );
    if (len < 0 || !(buffer = malloc( len + 1 ))) { *out = NULL; return -1; }
    va_start( args, format );
    vsnprintf( buffer, len + 1, format, args );
    va_end( args );
    *out = buffer;
    return len;
}

#endif
