#include "hooks.hpp"

#include "common.hpp"
#include "gotpatch.hpp"
#include "sanitize.hpp"

#include <dlfcn.h>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace hk {

void repatch();  // 定义在文件末尾

namespace {

// ---------------------------------------------------------------------------
// 原函数指针
// ---------------------------------------------------------------------------
using fn_ptrace     = long (*)(int, pid_t, void *, void *);
using fn_syscall    = long (*)(long, ...);
using fn_open       = int (*)(const char *, int, ...);
using fn_openat     = int (*)(int, const char *, int, ...);
using fn_fopen      = FILE *(*)(const char *, const char *);
using fn_access     = int (*)(const char *, int);
using fn_faccessat  = int (*)(int, const char *, int, int);
using fn_stat       = int (*)(const char *, struct stat *);
using fn_fstat      = int (*)(int, struct stat *);
using fn_fstatat    = int (*)(int, const char *, struct stat *, int);
using fn_readlink   = ssize_t (*)(const char *, char *, size_t);
using fn_readlinkat = ssize_t (*)(int, const char *, char *, size_t);
using fn_close      = int (*)(int);
using fn_prop_get   = int (*)(const char *, char *);
using fn_dlopen     = void *(*)(const char *, int);
using fn_dlopen_ext = void *(*)(const char *, int, const void *);

fn_ptrace     o_ptrace      = nullptr;
fn_syscall    o_syscall     = nullptr;
fn_open       o_open        = nullptr;
fn_open       o_open64      = nullptr;
fn_openat     o_openat      = nullptr;
fn_openat     o_openat64    = nullptr;
fn_fopen      o_fopen       = nullptr;
fn_fopen      o_fopen64     = nullptr;
fn_access     o_access      = nullptr;
fn_faccessat  o_faccessat   = nullptr;
fn_stat       o_stat        = nullptr;
fn_stat       o_lstat       = nullptr;
fn_fstat      o_fstat       = nullptr;
fn_fstatat    o_fstatat     = nullptr;
fn_readlink   o_readlink    = nullptr;
fn_readlinkat o_readlinkat  = nullptr;
fn_close      o_close       = nullptr;
fn_prop_get   o_prop_get    = nullptr;
fn_dlopen     o_dlopen      = nullptr;
fn_dlopen_ext o_dlopen_ext  = nullptr;

// ---------------------------------------------------------------------------
// fd 影子表
//
// 我们给调用方的是 memfd，但对外必须表现得像原来的 /proc 文件：
//   - fstat 回真实 stat（/proc 文件 st_size 本来就是 0，所以 memfd 的 size 反而不露）
//   - readlink("/proc/self/fd/N") 回原始路径，别让人看到 /memfd:anon
// ---------------------------------------------------------------------------
constexpr int kSlots = 512;

std::atomic<int> g_slot_fd[kSlots];
struct stat      g_slot_st[kSlots];
char             g_slot_path[kSlots][192];

void slot_mark(int fd, const struct stat *st, const char *path) {
    const int i = fd & (kSlots - 1);
    if (st) g_slot_st[i] = *st;
    g_slot_path[i][0] = '\0';
    if (path) {
        size_t n = strlen(path);
        if (n >= sizeof(g_slot_path[i])) n = sizeof(g_slot_path[i]) - 1;
        memcpy(g_slot_path[i], path, n);
        g_slot_path[i][n] = '\0';
    }
    g_slot_fd[i].store(fd, std::memory_order_release);
}

bool slot_get(int fd, struct stat *st) {
    const int i = fd & (kSlots - 1);
    if (g_slot_fd[i].load(std::memory_order_acquire) != fd) return false;
    if (st) *st = g_slot_st[i];
    return true;
}

void slot_clear(int fd) {
    const int i = fd & (kSlots - 1);
    if (g_slot_fd[i].load(std::memory_order_acquire) == fd) {
        g_slot_fd[i].store(-1, std::memory_order_release);
    }
}

int redirect_sanitized(const char *real) {
    struct stat st{};
    const bool have = (raw_stat(real, &st) == 0);
    const int fd = build_filtered_fd(real);
    if (fd < 0) return -1;
    slot_mark(fd, have ? &st : nullptr, real);
    return fd;
}

// ---------------------------------------------------------------------------
// ptrace
// ---------------------------------------------------------------------------
long my_ptrace(int req, pid_t pid, void *addr, void *data) {
    if (req == PTRACE_TRACEME) {
        // 真实情况是：已被跟踪时返回 -1/EPERM。这里直接谎报成功。
        return 0;
    }
    if (req == PTRACE_ATTACH || req == PTRACE_SEIZE) {
        // 反向探测：试图 attach 自己 / 别的进程来观察权限差异
        errno = EPERM;
        return -1;
    }
    return o_ptrace ? o_ptrace(req, pid, addr, data) : -1;
}

// ---------------------------------------------------------------------------
// open 家族
// ---------------------------------------------------------------------------
int my_openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT
#ifdef O_TMPFILE
                 | O_TMPFILE
#endif
                 )) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (path) {
        const PathAction act = classify_path(path);
        if (act == PATH_HIDE) {
            errno = ENOENT;
            return -1;
        }
        if (act == PATH_SANITIZE) {
            const int fd = redirect_sanitized(path);
            if (fd >= 0) return fd;
        }
    }

    if (o_openat) return o_openat(dirfd, path, flags, mode);
    return raw_openat(dirfd, path, flags, mode);
}

int my_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT
#ifdef O_TMPFILE
                 | O_TMPFILE
#endif
                 )) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (path) {
        const PathAction act = classify_path(path);
        if (act == PATH_HIDE) {
            errno = ENOENT;
            return -1;
        }
        if (act == PATH_SANITIZE) {
            const int fd = redirect_sanitized(path);
            if (fd >= 0) return fd;
        }
    }

    if (o_open) return o_open(path, flags, mode);
    return raw_openat(AT_FDCWD, path, flags, mode);
}

FILE *my_fopen(const char *path, const char *mode) {
    if (path) {
        const PathAction act = classify_path(path);
        if (act == PATH_HIDE) {
            errno = ENOENT;
            return nullptr;
        }
        if (act == PATH_SANITIZE) {
            const int fd = redirect_sanitized(path);
            if (fd >= 0) return fdopen(fd, mode ? mode : "re");
        }
    }
    return o_fopen ? o_fopen(path, mode) : nullptr;
}

// ---------------------------------------------------------------------------
// 元数据：让被替换的 fd 看起来还是原来那个 /proc 文件
// ---------------------------------------------------------------------------
int my_fstat(int fd, struct stat *st) {
    if (st && slot_get(fd, st)) return 0;
    return o_fstat ? o_fstat(fd, st) : raw_fstat(fd, st);
}

int my_stat(const char *path, struct stat *st) {
    if (path && classify_path(path) == PATH_HIDE) {
        errno = ENOENT;
        return -1;
    }
    return o_stat ? o_stat(path, st) : raw_stat(path, st);
}

int my_lstat(const char *path, struct stat *st) {
    if (path && classify_path(path) == PATH_HIDE) {
        errno = ENOENT;
        return -1;
    }
    return o_lstat ? o_lstat(path, st) : raw_stat(path, st);
}

int my_fstatat(int dirfd, const char *path, struct stat *st, int flags) {
    if (path && classify_path(path) == PATH_HIDE) {
        errno = ENOENT;
        return -1;
    }
    return o_fstatat ? o_fstatat(dirfd, path, st, flags) : -1;
}

int my_access(const char *path, int mode) {
    if (path) {
        const PathAction act = classify_path(path);
        if (act == PATH_HIDE) {
            errno = ENOENT;
            return -1;
        }
        if (act == PATH_SANITIZE) return 0;
    }
    return o_access ? o_access(path, mode) : 0;
}

int my_faccessat(int dirfd, const char *path, int mode, int flags) {
    if (path) {
        const PathAction act = classify_path(path);
        if (act == PATH_HIDE) {
            errno = ENOENT;
            return -1;
        }
        if (act == PATH_SANITIZE) return 0;
    }
    return o_faccessat ? o_faccessat(dirfd, path, mode, flags) : -1;
}

ssize_t readlink_proc_fd(const char *path, char *buf, size_t size) {
    const char *p = nullptr;
    if (!strncmp(path, "/proc/self/fd/", 14)) p = path + 14;
    else if (!strncmp(path, "/proc/thread-self/fd/", 21)) p = path + 21;
    if (!p || *p < '0' || *p > '9') return -1;

    const int fd = atoi(p);
    const int i = fd & (kSlots - 1);
    if (g_slot_fd[i].load(std::memory_order_acquire) != fd) return -1;
    if (!g_slot_path[i][0]) return -1;

    size_t n = strlen(g_slot_path[i]);
    if (n > size) n = size;
    memcpy(buf, g_slot_path[i], n);
    return (ssize_t)n;
}

ssize_t my_readlink(const char *path, char *buf, size_t size) {
    if (path && !strncmp(path, "/proc/", 6)) {
        const ssize_t n = readlink_proc_fd(path, buf, size);
        if (n >= 0) return n;
    }
    if (path && classify_path(path) == PATH_HIDE) {
        errno = ENOENT;
        return -1;
    }
    return o_readlink ? o_readlink(path, buf, size) : -1;
}

ssize_t my_readlinkat(int dirfd, const char *path, char *buf, size_t size) {
    if (path && !strncmp(path, "/proc/", 6)) {
        const ssize_t n = readlink_proc_fd(path, buf, size);
        if (n >= 0) return n;
    }
    if (path && classify_path(path) == PATH_HIDE) {
        errno = ENOENT;
        return -1;
    }
    return o_readlinkat ? o_readlinkat(dirfd, path, buf, size) : -1;
}

int my_close(int fd) {
    slot_clear(fd);
    return o_close ? o_close(fd) : raw_close(fd);
}

// ---------------------------------------------------------------------------
// syscall：对付直接走 svc 的那批人
//
// 注意 bionic 的 syscall() 不转 errno，返回值本身就是 -errno，
// 所以这里也按同样的约定返回，不能 return -1。
// ---------------------------------------------------------------------------
long my_syscall(long nr, ...) {
    va_list ap;
    va_start(ap, nr);
    long a1 = va_arg(ap, long);
    long a2 = va_arg(ap, long);
    long a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long);
    long a6 = va_arg(ap, long);
    va_end(ap);

    if (nr == __NR_openat) return my_openat((int)a1, (const char *)a2, (int)a3, (int)a4);

#if defined(__NR_open)
    if (nr == __NR_open) return my_open((const char *)a1, (int)a2, (int)a3);
#endif

#if defined(__NR_ptrace)
    if (nr == __NR_ptrace) {
        const int req = (int)a1;
        if (req == PTRACE_TRACEME) return 0;
        if (req == PTRACE_ATTACH || req == PTRACE_SEIZE) return -EPERM;
    }
#endif

    return raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
}

// ---------------------------------------------------------------------------
// 属性兜底（resetprop 已经改过真值，这里只处理没配到的）
// ---------------------------------------------------------------------------
struct PropOverride {
    const char *name;
    const char *value;
};

const PropOverride kPropOverrides[] = {
    {"ro.kernel.qemu", "0"},
    {"ro.boot.qemu", "0"},
    {"ro.debuggable", "0"},
    {"ro.secure", "1"},
    {"ro.build.tags", "release-keys"},
    {"ro.build.type", "user"},
};

int my_prop_get(const char *name, char *value) {
    if (name) {
        for (const auto &o : kPropOverrides) {
            if (!strcmp(name, o.name)) {
                const size_t n = strlen(o.value);
                if (value) memcpy(value, o.value, n + 1);
                return (int)n;
            }
        }
    }
    return o_prop_get ? o_prop_get(name, value) : 0;
}

// ---------------------------------------------------------------------------
// 后加载的 so 也要补一遍
// ---------------------------------------------------------------------------
void my_dlopen_post() { repatch(); }

void *my_dlopen(const char *name, int flags) {
    void *h = o_dlopen ? o_dlopen(name, flags) : nullptr;
    if (h) my_dlopen_post();
    return h;
}

void *my_dlopen_ext(const char *name, int flags, const void *extinfo) {
    void *h = o_dlopen_ext ? o_dlopen_ext(name, flags, extinfo) : nullptr;
    if (h) my_dlopen_post();
    return h;
}

const HookSpec kSpecs[] = {
    {"ptrace",                       (void *)my_ptrace,      (void **)&o_ptrace},
    {"syscall",                      (void *)my_syscall,     (void **)&o_syscall},

    {"open",                         (void *)my_open,        (void **)&o_open},
    {"open64",                       (void *)my_open,        (void **)&o_open64},
    {"openat",                       (void *)my_openat,      (void **)&o_openat},
    {"openat64",                     (void *)my_openat,      (void **)&o_openat64},
    {"fopen",                        (void *)my_fopen,       (void **)&o_fopen},
    {"fopen64",                      (void *)my_fopen,       (void **)&o_fopen64},

    {"access",                       (void *)my_access,      (void **)&o_access},
    {"faccessat",                    (void *)my_faccessat,   (void **)&o_faccessat},

    {"stat",                         (void *)my_stat,        (void **)&o_stat},
    {"lstat",                        (void *)my_lstat,       (void **)&o_lstat},
    {"fstat",                        (void *)my_fstat,       (void **)&o_fstat},
    {"fstatat",                      (void *)my_fstatat,     (void **)&o_fstatat},

    {"readlink",                     (void *)my_readlink,    (void **)&o_readlink},
    {"readlinkat",                   (void *)my_readlinkat,  (void **)&o_readlinkat},
    {"close",                        (void *)my_close,       (void **)&o_close},

    {"__system_property_get",        (void *)my_prop_get,    (void **)&o_prop_get},

    {"dlopen",                       (void *)my_dlopen,      (void **)&o_dlopen},
    {"android_dlopen_ext",           (void *)my_dlopen_ext,  (void **)&o_dlopen_ext},
    {"__loader_dlopen",              (void *)my_dlopen,      (void **)&o_dlopen},
    {"__loader_android_dlopen_ext",  (void *)my_dlopen_ext,  (void **)&o_dlopen_ext},
};

constexpr size_t kSpecCount = sizeof(kSpecs) / sizeof(kSpecs[0]);

} // namespace

void repatch() {
    got_patch_all(kSpecs, kSpecCount);
}

void install_native_hooks() {
    for (int i = 0; i < kSlots; ++i) g_slot_fd[i].store(-1, std::memory_order_relaxed);
    repatch();
    HKINFO("native hooks installed");
}

} // namespace hk
