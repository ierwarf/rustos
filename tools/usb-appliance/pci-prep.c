// SPDX-License-Identifier: MIT
// Tiny L0 initramfs helper:
//   1. `clear-bus-master <0000:bb:dd.f>` clears PCI COMMAND.MASTER (bit 2)
//      on a VFIO target without needing pciutils/setpci.
//   2. `write-sparse <output>` reads stdin and writes a sparse file (punching
//      all-zero 64 KiB blocks via lseek) so a 4 GiB padded FAT32 disk image
//      consumes only its ~370 MiB of non-zero clusters in L0 tmpfs RAM.
//   3. `watch-power-button` blocks on ACPI Power Button evdev nodes (0% CPU)
//      and exits 0 on KEY_POWER press/release so L0 can flush runtime logs and
//      power off cleanly.
//   4. `sync-logs-loop <kvm_dir> <l0_boot_log> <dst_dir> <interval_sec>`
//      incrementally appends only newly written bytes of KVM/L0 text logs and
//      fdatasyncs each modified file individually (never global sync), so
//      runtime logs survive hard power-off with zero USB 2.0 UI stutter.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int is_all_zero(const uint8_t *buf, size_t len) {
    size_t i = 0;
    for (; i + sizeof(uint64_t) <= len; i += sizeof(uint64_t)) {
        uint64_t w;
        memcpy(&w, buf + i, sizeof(w));
        if (w != 0) return 0;
    }
    for (; i < len; i++) {
        if (buf[i] != 0) return 0;
    }
    return 1;
}

static int write_sparse(const char *path) {
    static uint8_t buf[65536];
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        fprintf(stderr, "pci-prep: open %s: %s\n", path, strerror(errno));
        return 1;
    }
    off_t total = 0;
    for (;;) {
        size_t got = 0;
        while (got < sizeof(buf)) {
            ssize_t n = read(STDIN_FILENO, buf + got, sizeof(buf) - got);
            if (n < 0) {
                if (errno == EINTR) continue;
                fprintf(stderr, "pci-prep: read stdin: %s\n", strerror(errno));
                close(fd);
                return 1;
            }
            if (n == 0) break;
            got += (size_t)n;
        }
        if (got == 0) break;
        if (is_all_zero(buf, got)) {
            if (lseek(fd, (off_t)got, SEEK_CUR) < 0) {
                fprintf(stderr, "pci-prep: lseek %s: %s\n", path, strerror(errno));
                close(fd);
                return 1;
            }
        } else {
            size_t off = 0;
            while (off < got) {
                ssize_t w = write(fd, buf + off, got - off);
                if (w < 0) {
                    if (errno == EINTR) continue;
                    fprintf(stderr, "pci-prep: write %s: %s\n", path, strerror(errno));
                    close(fd);
                    return 1;
                }
                off += (size_t)w;
            }
        }
        total += (off_t)got;
    }
    if (ftruncate(fd, total) != 0) {
        fprintf(stderr, "pci-prep: ftruncate %s: %s\n", path, strerror(errno));
        close(fd);
        return 1;
    }
    if (close(fd) != 0) {
        fprintf(stderr, "pci-prep: close %s: %s\n", path, strerror(errno));
        return 1;
    }
    return 0;
}

static int watch_power_button(void) {
    struct pollfd pfds[16];
    nfds_t count = 0;

    for (unsigned i = 0; i < 16 && count < 16; i++) {
        char sys_path[128];
        char name[128];
        snprintf(sys_path, sizeof(sys_path), "/sys/class/input/event%u/device/name", i);
        int nfd = open(sys_path, O_RDONLY | O_CLOEXEC);
        if (nfd < 0) continue;
        ssize_t n = read(nfd, name, sizeof(name) - 1);
        close(nfd);
        if (n <= 0) continue;
        name[n] = '\0';
        if (strstr(name, "Power Button") == NULL) continue;
        char dev_path[64];
        snprintf(dev_path, sizeof(dev_path), "/dev/input/event%u", i);
        int efd = open(dev_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (efd < 0) continue;
        pfds[count].fd = efd;
        pfds[count].events = POLLIN;
        pfds[count].revents = 0;
        count++;
        fprintf(stderr, "pci-prep: watching power button %s (%s)\n", dev_path, name);
    }
    if (count == 0) {
        fprintf(stderr, "pci-prep: no ACPI Power Button evdev node found\n");
        return 1;
    }
    for (;;) {
        int pr = poll(pfds, count, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (nfds_t i = 0; i < count; i++) {
            if (!(pfds[i].revents & POLLIN)) continue;
            struct input_event ev;
            while (read(pfds[i].fd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) {
                if (ev.type == EV_KEY && ev.code == KEY_POWER && (ev.value == 1 || ev.value == 0)) {
                    for (nfds_t j = 0; j < count; j++) close(pfds[j].fd);
                    return 0;
                }
            }
        }
    }
    for (nfds_t j = 0; j < count; j++) close(pfds[j].fd);
    return 1;
}

static void sync_one_log_delta(const char *src_path, const char *dst_path, off_t *cursor) {
    static uint8_t buf[65536];
    struct stat st;
    if (stat(src_path, &st) != 0 || st.st_size <= 0) {
        return;
    }
    if (st.st_size == *cursor) {
        return;
    }
    int truncate_dst = (*cursor == 0);
    if (st.st_size < *cursor) {
        *cursor = 0;
        truncate_dst = 1;
    }
    int sfd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) {
        return;
    }
    int dflags = O_WRONLY | O_CREAT | O_CLOEXEC | (truncate_dst ? O_TRUNC : 0);
    int dfd = open(dst_path, dflags, 0644);
    if (dfd < 0) {
        close(sfd);
        return;
    }
    if (lseek(sfd, *cursor, SEEK_SET) < 0 || lseek(dfd, *cursor, SEEK_SET) < 0) {
        close(dfd);
        close(sfd);
        return;
    }
    off_t target = st.st_size;
    off_t pos = *cursor;
    int wrote_any = 0;
    while (pos < target) {
        size_t want = (size_t)((target - pos) > (off_t)sizeof(buf) ? (off_t)sizeof(buf) : (target - pos));
        ssize_t n = read(sfd, buf, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        size_t off = 0;
        int ok = 1;
        while (off < (size_t)n) {
            ssize_t w = write(dfd, buf + off, (size_t)n - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                ok = 0;
                break;
            }
            off += (size_t)w;
        }
        if (!ok) break;
        pos += (off_t)n;
        wrote_any = 1;
    }
    if (wrote_any) {
        (void)fdatasync(dfd);
        *cursor = pos;
    }
    close(dfd);
    close(sfd);
}

static int sync_logs_loop(const char *kvm_dir, const char *l0_boot_log,
                          const char *dst_dir, unsigned interval_sec) {
    static const char *const kvm_files[] = {
        "rustos-debugcon.log",
        "rustos-serial.log",
        "linux-dvm-serial.log",
        "rustos-vmm.stderr.log",
        "linux-dvm-vmm.stderr.log",
        "failure-summary.json",
    };
    enum { N_KVM = (int)(sizeof(kvm_files) / sizeof(kvm_files[0])) };
    off_t cursors[N_KVM + 1];
    memset(cursors, 0, sizeof(cursors));
    if (interval_sec < 2U) interval_sec = 2U;

    /* Initial boot snapshot at 12 s, then incremental appends every interval_sec. */
    sleep(12U);
    for (;;) {
        char src[512];
        char dst[512];
        for (int i = 0; i < N_KVM; i++) {
            snprintf(src, sizeof(src), "%s/%s", kvm_dir, kvm_files[i]);
            snprintf(dst, sizeof(dst), "%s/%s", dst_dir, kvm_files[i]);
            sync_one_log_delta(src, dst, &cursors[i]);
        }
        snprintf(dst, sizeof(dst), "%s/l0-boot.log", dst_dir);
        sync_one_log_delta(l0_boot_log, dst, &cursors[N_KVM]);
        sleep(interval_sec);
    }
    return 0;
}

int main(int argc, char **argv) {
    char path[256];
    uint8_t cmd[2];
    int fd;

    if (argc == 2 && strcmp(argv[1], "watch-power-button") == 0) {
        return watch_power_button();
    }
    if (argc == 6 && strcmp(argv[1], "sync-logs-loop") == 0) {
        unsigned interval = (unsigned)strtoul(argv[5], NULL, 10);
        return sync_logs_loop(argv[2], argv[3], argv[4], interval);
    }
    if (argc == 3 && strcmp(argv[1], "write-sparse") == 0) {
        return write_sparse(argv[2]);
    }
    if (argc != 3 || strcmp(argv[1], "clear-bus-master") != 0) {
        fprintf(stderr, "usage: %s clear-bus-master <0000:bb:dd.f> | write-sparse <out> | watch-power-button | sync-logs-loop <kvm> <bootlog> <dst> <sec>\n", argv[0]);
        return 2;
    }
    if (snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/config", argv[2]) >= (int)sizeof(path)) {
        fprintf(stderr, "pci-prep: BDF path too long\n");
        return 2;
    }
    fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "pci-prep: open %s: %s\n", path, strerror(errno));
        return 1;
    }
    if (pread(fd, cmd, sizeof(cmd), 4) != (ssize_t)sizeof(cmd)) {
        fprintf(stderr, "pci-prep: read PCI_COMMAND %s: %s\n", path, strerror(errno));
        close(fd);
        return 1;
    }
    uint16_t val = (uint16_t)cmd[0] | ((uint16_t)cmd[1] << 8);
    if (val & 0x0004U) {
        val &= (uint16_t)~0x0004U;
        cmd[0] = (uint8_t)(val & 0xffU);
        cmd[1] = (uint8_t)(val >> 8);
        if (pwrite(fd, cmd, sizeof(cmd), 4) != (ssize_t)sizeof(cmd)) {
            fprintf(stderr, "pci-prep: write PCI_COMMAND %s: %s\n", path, strerror(errno));
            close(fd);
            return 1;
        }
    }
    if (pread(fd, cmd, sizeof(cmd), 4) != (ssize_t)sizeof(cmd)) {
        fprintf(stderr, "pci-prep: verify PCI_COMMAND %s: %s\n", path, strerror(errno));
        close(fd);
        return 1;
    }
    uint16_t after = (uint16_t)cmd[0] | ((uint16_t)cmd[1] << 8);
    close(fd);
    if (after & 0x0004U) {
        fprintf(stderr, "pci-prep: PCI_COMMAND.MASTER still set on %s (0x%04x)\n", argv[2], after);
        return 1;
    }
    return 0;
}
