/* Private diagnostic shared with apps/wayclick/src/app_backing_probe.rs.
 * The second page is CPU-only; it is never included in the EGL image.
 */
#ifndef RUSTOS_DVM_APP_BACKING_H
#define RUSTOS_DVM_APP_BACKING_H
#define APP_BACKING_PAGE 4096U
/* 128-byte pitch failed LINEAR import on the registered RadeonSI profile.
 * Keep a full page of pixels at 256-byte pitch before the control page. */
#define APP_BACKING_WIDTH 64U
#define APP_BACKING_HEIGHT 16U
#define APP_BACKING_STRIDE (APP_BACKING_WIDTH * 4U)
#if APP_BACKING_STRIDE * APP_BACKING_HEIGHT != APP_BACKING_PAGE
#error app backing pixels must occupy exactly one page
#endif
#define APP_BACKING_BYTES (2U * APP_BACKING_PAGE)
#define APP_BACKING_SOURCE_READY 0x52534701U
#define APP_BACKING_DEST_READY 0x52534702U
#define APP_BACKING_COMPLETE 0x52534703U
#define APP_BACKING_WORKER "/usr/libexec/rustos-dvm-app-backing"
#define APP_BACKING_SOURCE_FD 3
#define APP_BACKING_DEST_FD 4
#endif
