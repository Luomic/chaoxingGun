#pragma once

namespace hk {

// 路径处理策略
enum PathAction {
    PATH_PASS     = 0,  // 原样放行
    PATH_SANITIZE = 1,  // 存在，但内容要脱敏（maps / status / mountinfo ...）
    PATH_HIDE     = 2,  // 假装不存在，直接 ENOENT
};

PathAction classify_path(const char *path);

// 把 real_path 脱敏后写进一个 memfd，返回已 seek 到 0 的 fd；失败返回 -1。
int build_filtered_fd(const char *real_path);

} // namespace hk
