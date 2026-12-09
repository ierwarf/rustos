/* Host unit test for key_repeat.h:
 *   gcc -Wall -O2 -I. key_repeat_test.c -o key_repeat_test && ./key_repeat_test
 * Run from vendor/wine/dlls/win32u/rustos. Not part of the Wine build. */
#include "key_repeat.h"
#include <assert.h>

#define MS(x) ((uint64_t)(x) * 1000000u)

int main(void)
{
    KeyRepeat r = {0};
    key_repeat_press(&r, 30, MS(10));
    assert(!key_repeat_fire(&r, MS(1000))); /* no compositor rate yet */
    key_repeat_configure(&r, 25, 600);
    key_repeat_press(&r, 30, MS(10));
    assert(!key_repeat_fire(&r, MS(609)));
    assert(key_repeat_fire(&r, MS(610)));
    assert(!key_repeat_fire(&r, MS(649)));
    assert(key_repeat_fire(&r, MS(650)));
    key_repeat_release(&r, 31);
    assert(key_repeat_fire(&r, MS(900))); /* missed periods coalesce */
    assert(!key_repeat_fire(&r, MS(900)) && r.due_ns == MS(930));

    key_repeat_press(&r, 31, MS(910));
    key_repeat_release(&r, 30);
    assert(!key_repeat_fire(&r, MS(1509)) && key_repeat_fire(&r, MS(1510)));
    key_repeat_release(&r, 31);
    assert(!key_repeat_fire(&r, MS(2000)));
    key_repeat_press(&r, 30, MS(2000));
    key_repeat_cancel(&r); /* focus lost or window unmap */
    assert(!key_repeat_fire(&r, MS(3000)));
    key_repeat_press(&r, 30, MS(3000));
    key_repeat_configure(&r, 0, 0);
    assert(!key_repeat_fire(&r, MS(4000)));
    return 0;
}
