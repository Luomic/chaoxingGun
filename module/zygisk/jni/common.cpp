#include "common.hpp"

#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace hk {

int g_debug = 0;

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

static Config g_cfg;

Config &config() { return g_cfg; }

static void trim(std::string &s) {
    size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
    s = s.substr(b, e - b);
}

void split_csv(const std::string &s, std::vector<std::string> &out) {
    size_t start = 0;
    while (start <= s.size()) {
        size_t comma = s.find(',', start);
        std::string item = (comma == std::string::npos)
                               ? s.substr(start)
                               : s.substr(start, comma - start);
        trim(item);
        if (!item.empty()) out.push_back(item);
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
}

bool contains_ci(const std::string &hay, const char *needle) {
    if (!needle || !*needle) return false;
    const size_t n = strlen(needle);
    if (hay.size() < n) return false;
    for (size_t i = 0; i + n <= hay.size(); ++i) {
        size_t k = 0;
        for (; k < n; ++k) {
            char a = hay[i + k], b = needle[k];
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a != b) break;
        }
        if (k == n) return true;
    }
    return false;
}

void load_config(const char *data, size_t len) {
    if (!data || len == 0) return;

    size_t i = 0;
    while (i < len) {
        size_t j = i;
        while (j < len && data[j] != '\n') ++j;
        std::string line(data + i, j - i);
        i = j + 1;

        trim(line);
        if (line.empty() || line[0] == '#') continue;

        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;

        std::string key = line.substr(0, eq);
        std::string val = line.substr(eq + 1);
        trim(key);
        trim(val);

        if (val.size() >= 2 && (val.front() == '"' || val.front() == '\'') &&
            val.back() == val.front()) {
            val = val.substr(1, val.size() - 2);
        }

        if (key == "HK_VERBOSE") {
            g_debug = (val == "1");
        } else if (key == "HK_TARGETS") {
            g_cfg.targets.clear();
            split_csv(val, g_cfg.targets);
        } else if (key == "HK_ALL") {
            g_cfg.all_packages = (val == "1");
        } else if (key == "HK_NATIVE") {
            g_cfg.native = (val == "1");
        } else if (key == "HK_FORCE_UNMOUNT") {
            g_cfg.force_unmount = (val == "1");
        } else if (key == "HK_HIDE_MOUNTS") {
            g_cfg.hide_mounts = (val == "1");
        } else if (key == "HK_HIDE_QEMU_PATHS") {
            g_cfg.hide_qemu_paths = (val == "1");
        } else if (key == "HK_EXTRA_TOKENS") {
            split_csv(val, g_cfg.tokens);
        }
    }

    HKLOG("config: %zu targets, all=%d native=%d unmount=%d tokens=%zu",
          g_cfg.targets.size(), (int)g_cfg.all_packages, (int)g_cfg.native,
          (int)g_cfg.force_unmount, g_cfg.tokens.size());
}

bool is_target(const char *process_name) {
    if (!process_name || !*process_name) return false;

    // 自己的进程不碰，避免 hook 自己
    if (strstr(process_name, "hidekit")) return false;

    if (g_cfg.all_packages) {
        // 全量模式也要避开 system_server / zygote 这类
        if (!strncmp(process_name, "android", 7)) return false;
        if (!strncmp(process_name, "com.android.systemui", 20)) return false;
        if (!strncmp(process_name, "zygote", 6)) return false;
        return true;
    }

    const size_t plen = strlen(process_name);

    for (const auto &t : g_cfg.targets) {
        if (t.empty()) continue;
        if (t == process_name) return true;
        // 子进程 com.foo.bar:push
        if (plen > t.size() + 1 &&
            process_name[t.size()] == ':' &&
            strncmp(process_name, t.c_str(), t.size()) == 0) {
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// 裸系统调用
// ---------------------------------------------------------------------------

long raw_syscall6(long nr, long a1, long a2, long a3, long a4, long a5, long a6) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    register long x4 __asm__("x4") = a5;
    register long x5 __asm__("x5") = a6;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;

#elif defined(__arm__)
    register long r7 __asm__("r7") = nr;
    register long r0 __asm__("r0") = a1;
    register long r1 __asm__("r1") = a2;
    register long r2 __asm__("r2") = a3;
    register long r3 __asm__("r3") = a4;
    register long r4 __asm__("r4") = a5;
    register long r5 __asm__("r5") = a6;
    __asm__ volatile("svc #0"
                     : "+r"(r0)
                     : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
                     : "memory", "cc");
    return r0;

#elif defined(__x86_64__)
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3),
                       "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;

#elif defined(__i386__)
    long ret;
    __asm__ volatile("int $0x80"
                     : "=a"(ret)
                     : "a"(nr), "b"(a1), "c"(a2), "d"(a3), "S"(a4), "D"(a5)
                     : "memory");
    (void)a6;
    return ret;

#else
    errno = ENOSYS;
    return -1;
#endif
}

int raw_openat(int dirfd, const char *path, int flags, int mode) {
    return (int)raw_syscall6(__NR_openat, dirfd, (long)path, flags, mode, 0, 0);
}

int raw_close(int fd) {
    return (int)raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
}

int raw_fstat(int fd, void *st) {
    return (int)raw_syscall6(__NR_fstat, fd, (long)st, 0, 0, 0, 0);
}

int raw_stat(const char *path, void *st) {
#if defined(__LP64__)
    return (int)raw_syscall6(__NR_newfstatat, AT_FDCWD, (long)path, (long)st, 0, 0, 0);
#else
    return (int)raw_syscall6(__NR_fstatat64, AT_FDCWD, (long)path, (long)st, 0, 0, 0);
#endif
}

int raw_mprotect(void *addr, size_t len, int prot) {
    return (int)raw_syscall6(__NR_mprotect, (long)addr, (long)len, prot, 0, 0, 0);
}

int raw_memfd_create(const char *name, unsigned int flags) {
    return (int)raw_syscall6(__NR_memfd_create, (long)name, (long)flags, 0, 0, 0, 0);
}

long raw_read(int fd, void *buf, size_t len) {
    return raw_syscall6(__NR_read, fd, (long)buf, (long)len, 0, 0, 0);
}

long raw_write(int fd, const void *buf, size_t len) {
    return raw_syscall6(__NR_write, fd, (long)buf, (long)len, 0, 0, 0);
}

long raw_lseek(int fd, long off, int whence) {
    return raw_syscall6(__NR_lseek, fd, off, whence, 0, 0, 0);
}

bool read_all_path(const char *path, std::string &out) {
    int fd = raw_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return false;

    out.clear();
    char buf[4096];
    for (;;) {
        long n = raw_read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            raw_close(fd);
            return false;
        }
        if (n == 0) break;
        out.append(buf, (size_t)n);
    }
    raw_close(fd);
    return true;
}

} // namespace hk
