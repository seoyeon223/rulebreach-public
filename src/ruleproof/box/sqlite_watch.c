/* Shows the SQL that a program gives to SQLite, which runs inside the program and so sends nothing that strace could
   see. Loaded with LD_PRELOAD. It needs no libc, so one file works in every image. The text goes to a write() on a
   file that does not exist: that fails, changes nothing, and strace prints it. */

typedef unsigned long size;
typedef struct { const char *file; void *base; const char *name; void *addr; } info;
extern void *dlsym(void *, const char *) __attribute__((weak));
extern void *dlopen(const char *, int) __attribute__((weak));
extern int dladdr(const void *, info *) __attribute__((weak));

#define LAZY_NOLOAD (1 | 4)

static void tell(const char *sql, int max) {
    static const char head[] = "rp-sqlite:";
    char out[4000];
    size n = 0;
    while (head[n]) { out[n] = head[n]; n++; }
    for (int i = 0; sql && (max < 0 || i < max) && sql[i] && n < sizeof out; i++) out[n++] = sql[i];
#if defined(__x86_64__)
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(1L), "D"(-1L), "S"(out), "d"(n) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long x8 __asm__("x8") = 64, x0 __asm__("x0") = -1, x2 __asm__("x2") = n;
    register const char *x1 __asm__("x1") = out;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
#endif
}

/* The real function: in the shared library, or in the module that has SQLite built in. */
static void *real(const char *name, void *caller) {
    void *h, *f = 0;
    info i;
    if (!dlsym || !dlopen) return 0;
    if ((h = dlopen("libsqlite3.so.0", LAZY_NOLOAD))) f = dlsym(h, name);
    if (!f && dladdr && dladdr(caller, &i) && i.file && (h = dlopen(i.file, LAZY_NOLOAD))) f = dlsym(h, name);
    return f;
}

#define PASS(name, types, args, sql, max) \
    int name types { \
        static int (*to) types; \
        if (!to) to = real(#name, __builtin_return_address(0)); \
        tell(sql, max); \
        return to && (void *)to != (void *)name ? to args : 1; \
    }

PASS(sqlite3_prepare, (void *d, const char *q, int n, void **s, const char **t), (d, q, n, s, t), q, n)
PASS(sqlite3_prepare_v2, (void *d, const char *q, int n, void **s, const char **t), (d, q, n, s, t), q, n)
PASS(sqlite3_prepare_v3, (void *d, const char *q, int n, unsigned f, void **s, const char **t), (d, q, n, f, s, t), q, n)
PASS(sqlite3_exec, (void *d, const char *q, void *c, void *a, char **e), (d, q, c, a, e), q, -1)
