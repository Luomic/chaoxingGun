#pragma once

namespace hk {

// 在 postAppSpecialize 里调用：对当前进程已加载的所有 ELF 打 GOT 补丁
void install_native_hooks();

} // namespace hk
