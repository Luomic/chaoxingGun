# chaoxingGun

[![build](https://github.com/Luomic/chaoxingGun/actions/workflows/build.yml/badge.svg)](https://github.com/Luomic/chaoxingGun/actions/workflows/build.yml)

一个 Zygisk 模块，用来抹掉 Android 上几类常见的「环境指纹」：

- QEMU / 模拟器特征（`ro.kernel.qemu`、`ranchu` / `goldfish`、`/dev/qemu_pipe`）
- `ro.build.*` 里的调试特征（`test-keys`、`userdebug`、`ro.debuggable=1`）
- Magisk 在目标进程 mount namespace 里留下的痕迹
- native 层的 `ptrace` 反调试探测、`/proc/self/maps` 与 `mountinfo` 的特征扫描

目标 Android 17（API 37），Android 13–16 同样适用。

## 别自己编

仓库里只有源码，二进制由 CI 出。

推一个 tag 就会自动编译四个 ABI 并挂到 Release 上：

```bash
git tag v1.0.0
git push origin v1.0.0
```

不想打 tag 就在 Actions 页面手动点 `Run workflow`，产物在 run 页面的 Artifacts 里。

工作流做的事：拉 NDK r28c → 用 CMake 编 `arm64-v8a` / `armeabi-v7a` / `x86_64` / `x86`
→ 检查 LOAD 段是否 16 KB 对齐 → 拼成 Magisk 刷机包 → 上传。
包里只有脚本和 `.so`，不带源码。

## 目录

```
.
├── .github/workflows/build.yml   云端构建
├── module/                       模块本体
│   ├── module.prop
│   ├── customize.sh              安装时校验 .so 是否存在
│   ├── common.sh                 属性读写函数，被下面两个脚本 source
│   ├── post-fs-data.sh           ro.* 改写
│   ├── service.sh                boot_completed 之后补漏
│   ├── uninstall.sh
│   ├── sepolicy.rule             空的，故意
│   ├── hidekit.conf.example      配置模板
│   └── zygisk/
│       ├── CMakeLists.txt
│       └── jni/                  Zygisk 模块的 C++ 源码
└── README.md
```

技术细节、配置项、已知边界写在 [`module/README.md`](module/README.md)。

## 安装

1. 从 Release 下 `HideKit-*.zip`
2. Magisk / KernelSU 里刷入，重启
3. 改 `/data/adb/hidekit/hidekit.conf`，把 `HK_TARGETS` 填成目标包名
4. 再重启一次

前提是 Magisk 里已经打开 Zygisk。
