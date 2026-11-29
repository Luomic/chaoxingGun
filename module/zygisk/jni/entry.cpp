#include "common.hpp"
#include "hooks.hpp"
#include "zygisk.hpp"

#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>

namespace {

zygisk::Api *g_api = nullptr;
JNIEnv *g_env = nullptr;
std::atomic<bool> g_is_target{false};

ssize_t read_full(int fd, void *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        const ssize_t n = read(fd, (char *)buf + off, len - off);
        if (n <= 0) return (n < 0) ? -1 : (ssize_t)off;
        off += (size_t)n;
    }
    return (ssize_t)off;
}

bool write_full(int fd, const void *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        const ssize_t n = write(fd, (const char *)buf + off, len - off);
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

// 配置文件必须在 preAppSpecialize 阶段取到：等到 postAppSpecialize，
// 目标进程的 mount namespace 里已经看不到 /data/adb 了。
bool load_config_from_companion() {
    if (!g_api) return false;

    const int s = g_api->connectCompanion();
    if (s < 0) {
        HKWARN("companion connect failed");
        return false;
    }

    const char req = 1;
    if (!write_full(s, &req, 1)) {
        close(s);
        return false;
    }

    uint32_t len = 0;
    if (read_full(s, &len, sizeof(len)) != (ssize_t)sizeof(len)) {
        close(s);
        return false;
    }
    if (len == 0 || len > (1u << 20)) {
        close(s);
        return false;
    }

    std::string buf(len, '\0');
    if (read_full(s, buf.data(), len) != (ssize_t)len) {
        close(s);
        return false;
    }
    close(s);

    hk::load_config(buf.data(), buf.size());
    return true;
}

// 运行在 root companion 进程里。每次目标进程 fork 都会连一次，
// 所以这里只做最轻的事：把配置文件原样回传。
void companion_handler(int fd) {
    char req = 0;
    if (read(fd, &req, 1) != 1) {
        close(fd);
        return;
    }

    std::string cfg;
    if (!hk::read_all_path("/data/adb/hidekit/hidekit.conf", cfg)) {
        cfg.clear();
    }

    const uint32_t len = (uint32_t)cfg.size();
    if (write_full(fd, &len, sizeof(len)) && len > 0) {
        write_full(fd, cfg.data(), len);
    }
    close(fd);
}

class HideKitModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        g_api = api;
        g_env = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!g_api || !g_env || !args) return;

        load_config_from_companion();

        const char *name = nullptr;
        if (args->nice_name) {
            name = g_env->GetStringUTFChars(args->nice_name, nullptr);
        }

        const bool hit = hk::is_target(name);

        if (name) {
            g_env->ReleaseStringUTFChars(args->nice_name, name);
        }

        if (!hit) return;

        g_is_target.store(true, std::memory_order_release);

        if (hk::config().force_unmount) {
            // 不管用户有没有把 App 加入 denylist，都强制触发 unmount，
            // 把 /data/adb 下的模块目录从这个进程的命名空间里摘掉。
            g_api->setOption(zygisk::FORCE_DENYLIST_UNMOUNT);
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!g_is_target.load(std::memory_order_acquire)) return;
        if (!hk::config().native) return;

        hk::install_native_hooks();

        // post 之后 Zygisk 会从进程里卸载，API 句柄失效，别再用
        g_api = nullptr;
        g_env = nullptr;
    }
};

} // namespace

REGISTER_ZYGISK_MODULE(HideKitModule);
REGISTER_ZYGISK_COMPANION(companion_handler);
