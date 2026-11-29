#pragma once

#include <cstddef>

namespace hk {

struct HookSpec {
    const char *symbol;   // 目标符号名，例如 "ptrace"
    void       *replacement;
    void      **backup;   // 原函数指针落在这里；已经填过就不覆盖
};

// 扫描进程内所有已加载 ELF 的 GOT/PLT 重定位表，把命中符号的槽位换成 replacement。
// 返回实际改写的槽位数量。
size_t got_patch_all(const HookSpec *specs, size_t count);

} // namespace hk
