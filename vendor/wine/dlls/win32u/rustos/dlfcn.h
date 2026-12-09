#ifndef RUSTOS_DLFCN_H
#define RUSTOS_DLFCN_H
/* RustOS: no dynamic unix libraries. Every optional backend (FreeType,
 * fontconfig, EGL, Vulkan) is simply absent. */
#define RTLD_NOW 0
#define RTLD_GLOBAL 0
static inline void *dlopen( const char *name, int flags ) { return 0; }
static inline void *dlsym( void *handle, const char *name ) { return 0; }
static inline int dlclose( void *handle ) { return 0; }
static inline char *dlerror( void ) { return (char *)"not supported"; }
#endif
