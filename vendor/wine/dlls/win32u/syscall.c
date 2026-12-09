/*
 * Unix interface for Win32 syscalls
 *
 * Copyright (C) 2021 Alexandre Julliard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */


#include <stdarg.h>

#include "ntstatus.h"
#include "windef.h"
#include "winnt.h"
#include "ntgdi_private.h"
#include "ntuser_private.h"
#include "ntuser.h"
#include "wine/asm.h"
#include "win32syscalls.h"

ULONG_PTR zero_bits = 0;

#if defined(__aarch64__) && defined(__APPLE__)

/* macOS doesn't follow the standard ABI for stack packing: types
 * smaller that 64-bit are packed on the stack. The first 8 args are
 * in registers, so it only affects a few functions.
 */

#define WRAP_FUNC(name,code) \
    extern NTSTATUS wrap_##name(void); \
    __ASM_GLOBAL_FUNC( wrap_##name, code "b " __ASM_NAME(#name) )

WRAP_FUNC( NtGdiAlphaBlend, /* int, int, DWORD, HANDLE */
           "ldp x8, x9, [sp, #0x08]\n\t"
           "ldr x10, [sp, #0x18]\n\t"
           "stp w8, w9, [sp, #0x4]\n\t"
           "str x10, [sp, #0x10]\n\t" )
WRAP_FUNC( NtGdiArcInternal, /* INT, INT */
           "ldr w8, [sp, #8]\n\t"
           "str w8, [sp, #4]\n\t" )
WRAP_FUNC( NtGdiBitBlt, /* DWORD, DWORD, FLONG */
           "ldp x8, x9, [sp, #8]\n\t"
           "stp w8, w9, [sp, #4]\n\t" )
WRAP_FUNC( NtGdiCreateDIBitmapInternal, /* UINT, ULONG, HANDLE */
           "ldp x8, x9, [sp, #8]\n\t"
           "str w8, [sp, #4]\n\t"
           "str x9, [sp, #8]\n\t" )
WRAP_FUNC( NtGdiExtCreatePen, /* ULONG, BOOL, HBRUSH */
           "ldp x8, x9, [sp, #8]\n\t"
           "str w8, [sp, #4]\n\t"
           "str x9, [sp, #8]\n\t" )
WRAP_FUNC( NtGdiMaskBlt, /* HBITMAP, INT, INT, DWORD, DWORD */
           "ldp x8, x9, [sp, #0x8]\n\t"
           "ldp x10, x11, [sp, #0x18]\n\t"
           "stp w8, w9, [sp, #0x8]\n\t"
           "stp w10, w11, [sp, #0x10]\n\t" )
WRAP_FUNC( NtGdiPlgBlt,/* INT, INT, DWORD */
           "ldp x8, x9, [sp, #8]\n\t"
           "stp w8, w9, [sp, #4]\n\t" )
WRAP_FUNC( NtGdiSetDIBitsToDeviceInternal, /* UINT, void*, BITMAPINFO*, UINT, UINT, UINT, BOOL, HANDLE */
           "ldp x8, x9, [sp, #0x20]\n\t"
           "ldp x10, x11, [sp, #0x30]\n\t"
           "str w8, [sp, #0x1c]\n\t"
           "stp w9, w10, [sp, #0x20]\n\t"
           "str x11, [sp, #0x28]\n\t" )
WRAP_FUNC( NtGdiStretchBlt, /* INT, INT, DWORD, COLORREF */
           "ldr w8, [sp, #0x8]\n\t"
           "ldp x9, x10, [sp, #0x10]\n\t"
           "str w8, [sp, #0x4]\n\t"
           "stp w9, w10, [sp, #0x8]\n\t" )
WRAP_FUNC( NtGdiStretchDIBitsInternal, /* INT, void*, BITMAPINFO*, UINT, DWORD, UINT, UINT, HANDLE */
           "ldp x8, x9, [sp, #0x20]\n\t"
           "ldp x10, x11, [sp, #0x30]\n\t"
           "str w8, [sp, #0x1c]\n\t"
           "stp w9, w10, [sp, #0x20]\n\t"
           "str x11, [sp, #0x28]\n\t" )
WRAP_FUNC( NtGdiTransparentBlt, /* int, int, UINT */
           "ldp x8, x9, [sp, #8]\n\t"
           "stp w8, w9, [sp, #4]\n\t" )
WRAP_FUNC( NtUserDeferWindowPosAndBand, /* UINT, UINT */
           "ldr w8, [sp, #8]\n\t"
           "str w8, [sp, #4]\n\t" )

#define NtGdiAlphaBlend wrap_NtGdiAlphaBlend
#define NtGdiArcInternal wrap_NtGdiArcInternal
#define NtGdiBitBlt wrap_NtGdiBitBlt
#define NtGdiCreateDIBitmapInternal wrap_NtGdiCreateDIBitmapInternal
#define NtGdiExtCreatePen wrap_NtGdiExtCreatePen
#define NtGdiMaskBlt wrap_NtGdiMaskBlt
#define NtGdiPlgBlt wrap_NtGdiPlgBlt
#define NtGdiSetDIBitsToDeviceInternal wrap_NtGdiSetDIBitsToDeviceInternal
#define NtGdiStretchBlt wrap_NtGdiStretchBlt
#define NtGdiStretchDIBitsInternal wrap_NtGdiStretchDIBitsInternal
#define NtGdiTransparentBlt wrap_NtGdiTransparentBlt
#define NtUserDeferWindowPosAndBand wrap_NtUserDeferWindowPosAndBand

#undef WRAP_FUNC

#endif  /* __aarch64__ && __APPLE__ */

/* RustOS: win32u runs in-process (no win32u.so, no syscall table). */

static void stub_syscall( const char *name )
{
    CONTEXT context = { .ContextFlags = CONTEXT_FULL };
    EXCEPTION_RECORD rec =
    {
        .ExceptionCode = EXCEPTION_WINE_STUB,
        .ExceptionFlags = EXCEPTION_NONCONTINUABLE,
        .NumberParameters = 2,
        .ExceptionInformation[0] = (ULONG_PTR)"win32u",
        .ExceptionInformation[1] = (ULONG_PTR)name,
    };
    NtGetContextThread( GetCurrentThread(), &context );
    rec.ExceptionAddress = (void *)context.Rip;
    NtRaiseException( &rec, &context, TRUE );
}

/* Windows entry points Wine does not implement (`@ stub -syscall` in the spec). */
#define SYSCALL_STUB(name) NTSTATUS WINAPI name(void) { stub_syscall( #name ); return STATUS_NOT_IMPLEMENTED; }
ALL_SYSCALL_STUBS

NTSTATUS rustos_win32u_init(void)
{
    return STATUS_SUCCESS;
}

struct user_thread_info *get_user_thread_info(void)
{
    TEB *cur = NtCurrentTeb();
    struct user_thread_info *info = cur ? cur->Win32ThreadInfo : NULL;

    if (!info)
    {
        TEB *teb = NtCurrentTeb();

        info = calloc( 1, sizeof(*info) );
        if (NtCurrentTeb()) NtCurrentTeb()->Win32ThreadInfo = info;
        list_init( &info->known_pointers );

        if (teb)
        {
#ifndef _WIN64
            if (teb->GdiBatchCount)
            {
                TEB64 *teb64 = (TEB64 *)(UINT_PTR)teb->GdiBatchCount;
                info->client_info = (struct ntuser_thread_info *)teb64->Win32ClientInfo;
            }
            else
#endif
            info->client_info = (struct ntuser_thread_info *)teb->Win32ClientInfo;
        }
    }
    return info;
}

/* RustOS: under WINE_UNIX_LIB the headers declare NtCurrentTeb as a function
 * exported by the unix ntdll; in this PE it is the usual %gs-relative read. */
TEB *NtCurrentTeb(void)
{
    TEB *teb;
    __asm__( "movq %%gs:0x30,%0" : "=r"(teb) );
    return teb;
}
