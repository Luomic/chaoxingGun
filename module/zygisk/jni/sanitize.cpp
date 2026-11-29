#include "sanitize.hpp"
#include "common.hpp"

#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace hk {

namespace {

// 假装不存在的路径：模拟器特有的设备节点和库
const char *kHideExact[] = {
    "/dev/qemu_pipe",
    "/dev/goldfish_pipe",
    "/dev/qemu_props",
    "/dev/qemu_trace",
    "/dev/socket/qemud",
    "/sys/qemu_trace",
    "/sys/qemu_trace/state",
    "/system/bin/qemu-props",
};

const char *kHidePrefix[] = {
    "/system/lib64/libqemu",
    "/system/lib/libqemu",
    "/system/lib64/libgoldfish",
    "/system/lib/libgoldfish",
    "/system/lib64/libqemu_",
    "/vendor/lib64/hw/gralloc.goldfish",
    "/vendor/lib/hw/gralloc.goldfish",
    "/vendor/lib64/hw/gps.goldfish",
    "/vendor/lib/hw/gps.goldfish",
};

// 存在但内容要过一遍的行式过滤
const char *kSanitizeExact[] = {
    "/proc/self/maps",
    "/proc/self/smaps",
    "/proc/self/smaps_rollup",
    "/proc/self/numa_maps",
    "/proc/self/status",
    "/proc/self/mountinfo",
    "/proc/self/mounts",
    "/proc/self/mountstats",
    "/proc/mounts",
    "/proc/misc",
    "/proc/version",
    "/proc/cpuinfo",
};

// 命中任意一个关键字的行会被整行丢掉
const char *kBuiltinTokens[] = {
    "magisk",
    "zygisk",
    "shamiko",
    "hidekit",
    "riru",
    "lsposed",
    "lspd",
    "edxposed",
    "xposed",
    "kernelsu",
    "apatch",
    "/data/adb",
    "/debug_ramdisk",
    "/sbin/.magisk",
    "qemu_pipe",
    "goldfish",
    "ranchu",
    "libqemu",
    "libgoldfish",
    "libnb.so",
    "libhoudini",
    "libndk_translation",
    "memfd:anon",
};

bool normalize(const char *in, char *out, size_t cap) {
    if (!in || in[0] != '/') return false;

    static const char kThreadSelf[] = "/proc/thread-self/";
    static const char kSelf[] = "/proc/self/";

    if (!strncmp(in, kThreadSelf, sizeof(kThreadSelf) - 1)) {
        snprintf(out, cap, "/proc/self/%s", in + sizeof(kThreadSelf) - 1);
        return true;
    }
    if (!strncmp(in, kSelf, sizeof(kSelf) - 1)) {
        snprintf(out, cap, "%s", in);
        return true;
    }
    // /proc/<自己的 pid>/... 归一化成 /proc/self/...
    if (!strncmp(in, "/proc/", 6)) {
        const char *p = in + 6;
        if (*p >= '0' && *p <= '9') {
            char *end = nullptr;
            long pid = strtol(p, &end, 10);
            if (end && *end == '/' && pid == (long)getpid()) {
                snprintf(out, cap, "/proc/self/%s", end + 1);
                return true;
            }
        }
    }
    snprintf(out, cap, "%s", in);
    return true;
}

bool is_dirty_line(const std::string &line) {
    for (const char *t : kBuiltinTokens) {
        if (contains_ci(line, t)) return true;
    }
    for (const auto &t : config().tokens) {
        if (contains_ci(line, t.c_str())) return true;
    }
    return false;
}

void filter_lines(const std::string &raw, std::string &out) {
    out.clear();
    out.reserve(raw.size());

    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        if (nl == std::string::npos) {
            nl = raw.size();
            std::string line = raw.substr(pos);
            if (!line.empty() && !is_dirty_line(line)) out.append(line);
            break;
        }
        std::string line = raw.substr(pos, nl - pos);
        if (!is_dirty_line(line)) {
            out.append(line);
            out.push_back('\n');
        }
        pos = nl + 1;
    }
}

void rewrite_tracer_pid(std::string &s) {
    static const char kKey[] = "TracerPid:";
    size_t p = 0;
    while ((p = s.find(kKey, p)) != std::string::npos) {
        size_t e = s.find('\n', p);
        if (e == std::string::npos) e = s.size();
        s.replace(p, e - p, "TracerPid:\t0");
        p += sizeof(kKey);  // 跳过 "TracerPid:"
    }
}

void rewrite_literal(std::string &s, const char *from, const char *to) {
    const size_t n = strlen(from);
    size_t p = 0;
    while ((p = s.find(from, p)) != std::string::npos) {
        s.replace(p, n, to);
        p += strlen(to);
    }
}

bool is_task_status(const char *p) {
    // /proc/self/task/<tid>/status
    static const char kPrefix[] = "/proc/self/task/";
    if (strncmp(p, kPrefix, sizeof(kPrefix) - 1) != 0) return false;
    const char *q = p + sizeof(kPrefix) - 1;
    if (*q < '0' || *q > '9') return false;
    while (*q >= '0' && *q <= '9') ++q;
    return strcmp(q, "/status") == 0;
}

bool build_content(const char *real, std::string &out) {
    std::string raw;
    if (!read_all_path(real, raw)) return false;

    char norm[256];
    if (!normalize(real, norm, sizeof(norm))) return false;

    if (strstr(norm, "/maps") || strstr(norm, "/mount")) {
        filter_lines(raw, out);
        return true;
    }
    if (strstr(norm, "/status")) {
        filter_lines(raw, out);
        rewrite_tracer_pid(out);
        return true;
    }
    if (!strcmp(norm, "/proc/version")) {
        rewrite_literal(raw, "goldfish", "generic");
        rewrite_literal(raw, "ranchu", "generic");
        filter_lines(raw, out);
        return true;
    }
    if (!strcmp(norm, "/proc/cpuinfo") || !strcmp(norm, "/proc/misc")) {
        filter_lines(raw, out);
        return true;
    }

    out = std::move(raw);
    return true;
}

} // namespace

PathAction classify_path(const char *path) {
    if (!path) return PATH_PASS;

    char norm[256];
    if (!normalize(path, norm, sizeof(norm))) return PATH_PASS;

    if (config().hide_qemu_paths) {
        for (const char *q : kHideExact) {
            if (!strcmp(norm, q)) return PATH_HIDE;
        }
        for (const char *q : kHidePrefix) {
            if (!strncmp(norm, q, strlen(q))) return PATH_HIDE;
        }
    }

    if (!config().hide_mounts) return PATH_PASS;

    for (const char *s : kSanitizeExact) {
        if (!strcmp(norm, s)) return PATH_SANITIZE;
    }
    if (is_task_status(norm)) return PATH_SANITIZE;

    return PATH_PASS;
}

int build_filtered_fd(const char *real_path) {
    std::string content;
    if (!build_content(real_path, content)) return -1;

    // 注意：memfd 的 inode 和真 /proc 文件不同，但 /proc 文件的 st_size 本来就是 0，
    // 所以调用方 fstat 时我们直接把真实 stat 回给它（见 hooks.cpp 的 slot_mark），
    // 只有 st_dev/st_ino 之外的信息一致——而 st_dev/st_ino 也是从真文件抓的。
    int fd = raw_memfd_create("anon", 0x0001U /* MFD_CLOEXEC */);
    if (fd < 0) return -1;

    size_t off = 0;
    while (off < content.size()) {
        long n = raw_write(fd, content.data() + off, content.size() - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            raw_close(fd);
            return -1;
        }
        off += (size_t)n;
    }

    raw_lseek(fd, 0, SEEK_SET);
    return fd;
}

} // namespace hk
