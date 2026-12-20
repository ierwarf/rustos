/* Separate the parent's return latency from successful child retirement.
 * The nonleader uses a different mask from its sleeping process leader. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { WARM = 3, N = 128, VFORK_N = 32 };
static uint64_t wall[2][N], retired[2][N];

static void check(int ok, const char *step) {
    if (!ok) { perror(step); _Exit(3); }
}

static uint64_t now(void) {
    struct timespec t;
    check(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t) == 0, "clock");
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static void reap(pid_t pid, int expected) {
    int status = -1;
    pid_t got;
    do { got = waitpid(pid, &status, 0); } while (got < 0 && errno == EINTR);
    if (got != pid || !WIFEXITED(status) || WEXITSTATUS(status) != expected) {
        fprintf(stderr, "handoff: wait pid=%d got=%d status=%d expected=%d\n", pid, got, status, expected);
        _Exit(4);
    }
}

static void *ordinary(void *arg) {
    int sibling = arg != NULL;
    unsigned cpu = 1 + sibling;
    check((syscall(SYS_gettid) != getpid()) == sibling, "thread role");
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    check(sched_setaffinity(0, sizeof(mask), &mask) == 0 && sched_getcpu() == (int)cpu, "pin");
    for (int i = -WARM; i < N; ++i) {
        uint64_t start = now();
        pid_t pid = fork();
        if (!pid) {
            unsigned birth = ~0u;
            cpu_set_t actual;
            CPU_ZERO(&actual);
            if (syscall(SYS_getcpu, &birth, NULL, NULL) || birth != cpu) _exit(51);
            if (syscall(SYS_sched_getaffinity, 0, sizeof(actual), &actual) < 0 ||
                !CPU_EQUAL(&mask, &actual)) _exit(52);
            _exit(41);
        }
        uint64_t returned = now();
        check(pid > 0, "fork");
        reap(pid, 41);
        uint64_t end = now();
        check(start < returned && returned <= end, "phase order");
        if (i >= 0) {
            wall[sibling][i] = returned - start;
            retired[sibling][i] = end - start;
        }
    }
    return NULL;
}

static void shared(const char *path) {
    char *args[] = {(char *)path, "exec-child", NULL};
    char *env[] = {NULL};
    pid_t pid = vfork();
    if (!pid) {
        if (!path) _exit(43);
        execve(path, args, env);
        _exit(44);
    }
    check(pid > 0, "vfork");
    reap(pid, path ? 42 : 43);
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "exec-child")) return 42;
    int guest = argc == 2 && !strcmp(argv[1], "linux");
    check(guest || argc == 1, "usage");
    ordinary(NULL);
    pthread_t sibling;
    errno = pthread_create(&sibling, NULL, ordinary, &argc);
    check(errno == 0, "create");
    errno = pthread_join(sibling, NULL);
    check(errno == 0, "join");
    for (int i = 0; i < VFORK_N; ++i) {
        shared(NULL);
        shared(guest ? "/probe" : "/partitions/C/apps/perfmore/perfmore.elf");
    }
    FILE *out = guest ? stdout : fopen("/partitions/C/apps/perfmore/result.txt", "w");
    check(out != NULL, "result");
    fputs("fork-handoff: begin v=1 n=128 warm=3\n", out);
    for (int role = 0; role < 2; ++role)
        for (int i = 0; i < N; ++i)
            fprintf(out, "fork-handoff: sibling=%d cpu=%d i=%d return=%" PRIu64 " wait=%" PRIu64 "\n",
                    role, role + 1, i, wall[role][i], retired[role][i]);
    fputs("fork-handoff: end forks=256 vfork_exit=32 vfork_exec=32\n", out);
    check(!ferror(out) && fflush(out) == 0, "flush");
    if (!guest) check(fsync(fileno(out)) == 0 && fclose(out) == 0, "persist");
    return 0;
}
