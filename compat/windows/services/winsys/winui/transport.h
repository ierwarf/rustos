#ifndef RUSTOS_WINUI_TRANSPORT_H
#define RUSTOS_WINUI_TRANSPORT_H
#include <stdint.h>
#include <stddef.h>

/* Keep in sync with rustos-user-abi/src/syscall.rs. This is not a Win32 import. */
enum { UI_SOCKET, UI_CONNECT, UI_SENDMSG, UI_RECVMSG, UI_MEMFD, UI_WRITE, UI_CLOSE, UI_RECVMSG_UNTIL };
static inline int64_t ui_syscall(uint32_t nr, uintptr_t op, uintptr_t a, uintptr_t b, uintptr_t c)
{
    uint64_t result = nr;
    register uintptr_t arg4 __asm__("r10") = c;
    __asm__ volatile("syscall" : "+a"(result) : "D"(op), "S"(a), "d"(b), "r"(arg4)
                     : "rcx", "r11", "memory");
    return (int64_t)result;
}
static inline int64_t transport(uintptr_t op, uintptr_t a, uintptr_t b, uintptr_t c)
{
    return ui_syscall(0x52550071, op, a, b, c);
}
static inline void ui_log(const char *s, size_t len)
{
    ui_syscall(0x52550001, (uintptr_t)s, len, 0, 0);
}
#define UI_LOG(literal) ui_log(literal, sizeof(literal) - 1)
#endif
