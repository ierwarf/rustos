/*
 * WAYLANDDRV initialization code
 *
 * Copyright 2020 Alexandre Frantzis for Collabora Ltd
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

#include "rustos_config.h"

#include <stdlib.h>

#include "ntstatus.h"

#include "waylanddrv.h"
#include "wine/debug.h"

WINE_DEFAULT_DEBUG_CHANNEL(waylanddrv);

char *process_name = NULL;

static const struct user_driver_funcs waylanddrv_funcs =
{
    .pGetKeyNameText = WAYLAND_GetKeyNameText,
    .pGetKeyboardLayoutList = WAYLAND_GetKeyboardLayoutList,
    .pMapVirtualKeyEx = WAYLAND_MapVirtualKeyEx,
    .pToUnicodeEx = WAYLAND_ToUnicodeEx,
    .pKbdLayerDescriptor = WAYLAND_KbdLayerDescriptor,
    .pReleaseKbdTables = WAYLAND_ReleaseKbdTables,
    .pNotifyIMEStatus = WAYLAND_NotifyIMEStatus,
    .pSetIMECompositionRect = WAYLAND_SetIMECompositionRect,
    .pGetWindowStyleMasks = WAYLAND_GetWindowStyleMasks,
    .pSetCursor = WAYLAND_SetCursor,
    .pSetCursorPos = WAYLAND_SetCursorPos,
    .pClipCursor = WAYLAND_ClipCursor,
    .pClipboardWindowProc = WAYLAND_ClipboardWindowProc,
    .pUpdateDisplayDevices = WAYLAND_UpdateDisplayDevices,
    .pDesktopWindowProc = WAYLAND_DesktopWindowProc,
    .pDestroyWindow = WAYLAND_DestroyWindow,
    .pSetLayeredWindowAttributes = WAYLAND_SetLayeredWindowAttributes,
    .pSetWindowIcons = WAYLAND_SetWindowIcons,
    .pSetWindowStyle = WAYLAND_SetWindowStyle,
    .pSetWindowText = WAYLAND_SetWindowText,
    .pSysCommand = WAYLAND_SysCommand,
    .pUpdateLayeredWindow = WAYLAND_UpdateLayeredWindow,
    .pWindowMessage = WAYLAND_WindowMessage,
    .pWindowPosChanging = WAYLAND_WindowPosChanging,
    .pCreateClientSurface = WAYLAND_CreateClientSurface,
    .pCreateWindowSurface = WAYLAND_CreateWindowSurface,
    .pWindowPosChanged = WAYLAND_WindowPosChanged,
};

static void wayland_init_process_name(void)
{
    WCHAR *p, *appname;
    WCHAR appname_lower[MAX_PATH];
    DWORD appname_len;
    DWORD appnamez_size;
    DWORD utf8_size;
    int i;

    appname = RtlGetCurrentPeb()->ProcessParameters->ImagePathName.Buffer;
    if (!appname) return;
    if ((p = wcsrchr(appname, '/'))) appname = p + 1;
    if ((p = wcsrchr(appname, '\\'))) appname = p + 1;
    appname_len = lstrlenW(appname);

    if (appname_len == 0 || appname_len >= MAX_PATH) return;

    for (i = 0; appname[i]; i++) appname_lower[i] = RtlDowncaseUnicodeChar(appname[i]);
    appname_lower[i] = 0;

    appnamez_size = (appname_len + 1) * sizeof(WCHAR);

    if (!RtlUnicodeToUTF8N(NULL, 0, &utf8_size, appname_lower, appnamez_size) &&
        (process_name = malloc(utf8_size)))
    {
        RtlUnicodeToUTF8N(process_name, utf8_size, &utf8_size, appname_lower, appnamez_size);
    }
}

static void CALLBACK wayland_read_events_thread(void *arg)
{
    for (;;)
    {
        ULONGLONG deadline = UINT64_MAX;

        if (!wayland_keyboard_next_repeat_deadline(&deadline))
            deadline = UINT64_MAX;

        if (rustos_wl_display_dispatch_queue_until(process_wayland.wl_display,
                                                   process_wayland.wl_event_queue,
                                                   deadline) == -1)
            break;

        wayland_keyboard_process_repeat();
    }

    /* This thread terminates only if an unrecoverable error occurred
     * during event reading (e.g., the connection to the Wayland
     * compositor is broken). */
    ERR("Failed to read events from the compositor, terminating process\n");
    NtTerminateProcess(NtCurrentProcess(), 1);
    RtlExitUserThread(1);
}

static LRESULT CALLBACK clipboard_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_NCCREATE:
    case WM_CLIPBOARDUPDATE:
    case WM_RENDERFORMAT:
    case WM_TIMER:
    case WM_DESTROYCLIPBOARD:
    case WM_USER:
        return WAYLAND_ClipboardWindowProc(hwnd, msg, wp, lp);
    }

    return NtUserMessageCall(hwnd, msg, wp, lp, 0, NtUserDefWindowProc, FALSE);
}

static void CALLBACK clipboard_thread(void *arg)
{
    static const WCHAR clipboard_classname[] = L"__winewayland_clipboard_manager";
    HINSTANCE instance = (HINSTANCE)RtlGetCurrentPeb()->ImageBaseAddress;
    UNICODE_STRING class_name, version = {0};
    struct client_menu_name *menu_name = NULL;
    WNDCLASSEXW class = {0};
    ATOM atom;
    MSG msg;
    HWND hwnd;

    RtlInitUnicodeString(&class_name, clipboard_classname);
    class.cbSize = sizeof(class);
    class.lpfnWndProc = clipboard_wndproc;
    class.hInstance = instance;
    class.lpszClassName = clipboard_classname;

    atom = NtUserRegisterClassExWOW(&class, &class_name, &version, NULL, 0, 0, NULL);
    if (!atom && RtlGetLastWin32Error() != ERROR_CLASS_ALREADY_EXISTS)
    {
        ERR("could not register clipboard window class err %lu\n", (unsigned long)RtlGetLastWin32Error());
        RtlExitUserThread(0);
    }

    /* The HWND_MESSAGE parent window may not have been created yet. It will be
     * created eventually, so keep trying. */
    while (!(hwnd = NtUserCreateWindowEx(0, &class_name, NULL, NULL, 0, 0, 0, 0, 0,
                                         HWND_MESSAGE, 0, instance, NULL, 0, instance,
                                         clipboard_classname, FALSE)) &&
           RtlGetLastWin32Error() == ERROR_INVALID_WINDOW_HANDLE)
    {
        NtYieldExecution();
    }

    if (!hwnd)
    {
        TRACE("failed to create clipboard window err %lu\n", (unsigned long)RtlGetLastWin32Error());
        NtUserUnregisterClass(&class_name, instance, &menu_name);
        RtlExitUserThread(0);
    }

    TRACE("created per-process clipboard window hwnd=%p\n", hwnd);

    while (NtUserGetMessage(&msg, 0, 0, 0)) NtUserDispatchMessage(&msg);
    RtlExitUserThread(0);
}

const struct user_driver_funcs *rustos_wayland_init_driver(void)
{
    static pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;
    static BOOL init_attempted = FALSE;
    static BOOL init_ok = FALSE;
    HANDLE thread;
    NTSTATUS status;

    pthread_mutex_lock(&init_lock);
    if (init_attempted)
    {
        pthread_mutex_unlock(&init_lock);
        return init_ok ? &waylanddrv_funcs : NULL;
    }
    init_attempted = TRUE;

    /* Set the user driver functions now so that they are available during
     * our initialization. We clear them on error. */
    __wine_set_user_driver(&waylanddrv_funcs, WINE_GDI_DRIVER_VERSION);

    wayland_init_process_name();

    if (!wayland_process_init())
    {
        __wine_set_user_driver(NULL, WINE_GDI_DRIVER_VERSION);
        pthread_mutex_unlock(&init_lock);
        return NULL;
    }

    /* Read wayland events from a dedicated thread. */
    status = RtlCreateUserThread(NtCurrentProcess(), NULL, FALSE, 0, 0, 0,
                                 wayland_read_events_thread, NULL, &thread, NULL);
    if (status)
        ERR("failed to start wayland event thread: %#x\n", (unsigned)status);
    else
        NtClose(thread);

    /* Handle clipboard events in a dedicated thread, if needed. */
    if (!process_wayland.zwlr_data_control_manager_v1)
    {
        status = RtlCreateUserThread(NtCurrentProcess(), NULL, FALSE, 0, 0, 0,
                                     clipboard_thread, NULL, &thread, NULL);
        if (status)
            ERR("failed to start clipboard thread: %#x\n", (unsigned)status);
        else
            NtClose(thread);
    }

    init_ok = TRUE;
    pthread_mutex_unlock(&init_lock);
    return &waylanddrv_funcs;
}
