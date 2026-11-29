#pragma once

#include <android/log.h>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#define HK_TAG "HideKit"

namespace hk {

extern int g_debug;

struct Config {
    bool native            = true;
    bool force_unmount     = true;
    bool hide_mounts       = true;
    bool hide_qemu_paths   = true;
    bool all_packages      = false;
    std::vector<std::string> targets;
    std::vector<std::string> tokens;
};

Config &config();

// 解析 hidekit.conf（KEY=VALUE 文本），会追加到已有配置上
void load_config(const char *data, size_t len);

// process_name 形如 com.foo.bar 或 com.foo.bar:push
bool is_target(const char *process_name);

// ---------------------------------------------------------------------------
// 裸系统调用
//
// 为什么不用 libc 的 openat/read：我们自己把 libc 的 GOT 项改掉了，
// 在 hook 内部再调 libc 会绕回来形成递归。所以 hook 的实现一律走 svc 直调。
// ---------------------------------------------------------------------------
long raw_syscall6(long nr, long a1, long a2, long a3, long a4, long a5, long a6);

int  raw_openat(int dirfd, const char *path, int flags, int mode);
int  raw_close(int fd);
int  raw_fstat(int fd, void *st);
int  raw_stat(const char *path, void *st);
int  raw_mprotect(void *addr, size_t len, int prot);
int  raw_memfd_create(const char *name, unsigned int flags);
long raw_read(int fd, void *buf, size_t len);
long raw_write(int fd, const void *buf, size_t len);
long raw_lseek(int fd, long off, int whence);

// ---------------------------------------------------------------------------
bool read_all_path(const char *path, std::string &out);
void split_csv(const std::string &s, std::vector<std::string> &out);
bool contains_ci(const std::string &hay, const char *needle);

} // namespace hk

#define HKLOG(...)  do { if (hk::g_debug) __android_log_print(ANDROID_LOG_DEBUG, HK_TAG, __VA_ARGS__); } while (0)
#define HKINFO(...) __android_log_print(ANDROID_LOG_INFO,  HK_TAG, __VA_ARGS__)
#define HKWARN(...) __android_log_print(ANDROID_LOG_WARN,  HK_TAG, __VA_ARGS__)
#define HKERR(...)  __android_log_print(ANDROID_LOG_ERROR, HK_TAG, __VA_ARGS__)
