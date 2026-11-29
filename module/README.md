# HideKit 模块技术说明

三件事分工明确，别混在一起理解：

| 层面 | 谁做 | 解决的问题 |
|---|---|---|
| 属性层 | `post-fs-data.sh` + resetprop | QEMU 标记、`ro.build.*` 的 debug 特征、开机校验状态 |
| 挂载层 | Magisk DenyList / `FORCE_DENYLIST_UNMOUNT` | `/data/adb` 目录、模块文件在目标进程里不可见 |
| native 层 | `zygisk/*.so` | `ptrace`、`/proc/self/maps`、`mountinfo`、`/dev/qemu_pipe` |

## 编译

**正常情况不要本地编。** 推 tag 让 `.github/workflows/build.yml` 出包，
`arm64-v8a` 和 `x86_64` 一次齐活，产物挂在 Release 上。

只有改 C++ 需要快速验证时才在本地跑：

```bash
export NDK=/path/to/android-ndk-r28c

cmake -S zygisk -B build/arm64-v8a \
      -DCMAKE_TOOLCHAIN_FILE=$NDK/build/cmake/android.toolchain.cmake \
      -DANDROID_ABI=arm64-v8a \
      -DANDROID_PLATFORM=android-35 \
      -DANDROID_STL=c++_static \
      -DCMAKE_BUILD_TYPE=Release
cmake --build build/arm64-v8a --parallel
```

产物落在 `zygisk/out/<abi>/<abi>.so`。

两件事要注意：

- **文件名不能改。** Zygisk 是按 `zygisk/<abi>.so` 的固定路径 dlopen 的，
  `CMakeLists.txt` 里已经把 `OUTPUT_NAME` 绑到 `${ANDROID_ABI}`。
- **必须有 16 KB 对齐。** Android 15 起这是硬要求，少了
  `-Wl,-z,max-page-size=16384` 库在 16K 内核上直接映射失败。
  CI 里有一条 `readelf` 检查会兜这个。

## 生效链路

**属性层。** `ro.*` 在 boot 完成后 property_service 就不受理写入了，所以必须在
`post-fs-data` 阶段用 `resetprop -n` 直接改属性共享内存区。改完之后 native 的
`__system_property_get` 和 Java 的 `SystemProperties.get` 读到都是新值，不需要任何
hook —— 这也顺便堵掉了「检测方直接 mmap `/dev/__properties__` 自己解析属性区」
这条绕过路。

**挂载层。** `FORCE_DENYLIST_UNMOUNT` 让 Magisk 在 specialization 阶段把这个进程
mount namespace 里的模块目录摘掉。效果是目标进程的 mount 表里真的没有 `/data/adb`，
比任何用户态过滤都干净。

代价是**配置文件必须在 `preAppSpecialize` 阶段就拿进内存** —— `postAppSpecialize`
时 `/data/adb` 已经看不到了。所以 `entry.cpp` 走 root companion socket 把配置一次性
取回来，之后全程只用内存里的副本。

**native 层。** `gotpatch.cpp` 遍历 `dl_iterate_phdr`，解析每个 ELF 的
`PT_DYNAMIC` → `DT_JMPREL` / `DT_RELA`，把命中符号的 GOT 槽位改成我们的函数。
改之前按 `/proc/self/maps` 里的段权限放开写，改完恢复原权限（RELRO 页要保持
`r--p`，否则 maps 里凭空多一个 `rw-p` 反而更显眼）。后加载的 so 靠 hook
`dlopen` / `android_dlopen_ext` 补打。

`/proc/self/maps` 不做「读出来删几行再返回」—— `read()` 按 offset 走，删行会让后续
lseek 全错位。这里的做法是换成一份预先过滤好的 memfd，并且：

- `fstat` 返回**真实 procfs 的 stat**（`/proc` 文件 `st_size` 本来就是 0，所以
  memfd 的 size 反而不露馅，`st_dev` / `st_ino` 也和真文件一致）
- `readlink("/proc/self/fd/N")` 返回原始路径，不让人看到 `/memfd:anon`

`ptrace` 的 `PTRACE_TRACEME` 直接返回 0（谎报未被跟踪），`PTRACE_ATTACH` /
`PTRACE_SEIZE` 返回 `EPERM`。另外单独 hook 了 `syscall`，拦
`syscall(__NR_openat, ...)` 和 `syscall(__NR_ptrace, ...)` 这两种绕过 libc 的写法。

## 配置

装好之后改 `/data/adb/hidekit/hidekit.conf`，格式固定 `KEY=VALUE`，不带引号。
模板见 `hidekit.conf.example`。

最常改的是三个：

```
HK_TARGETS=com.example.app        # 目标包名，逗号分隔，子进程自动命中
HK_VERBOSE=1                      # 开日志，写 /data/adb/hidekit/hidekit.log
HK_SPOOF_PRODUCT=0                # 要伪装机型才开，开了就得把下面几项填全
```

## 边界

**过不了 Play Integrity / SafetyNet。** 那是 TEE 里硬件 backed 的 key attestation，
跟这套用户态伪装是两个不相干的世界。

**内联 `svc #0` 绕不过。** 对方直接内联汇编发系统调用（不走 libc 的 `syscall()`），
GOT hook 一律失效。要拦只能上 seccomp-bpf 或者 inline hook `syscall` 本体，
两者都比现在这套脆弱得多。

**`dlsym` 拿到的函数指针绕不过。** 运行时 `dlsym(RTLD_DEFAULT, "ptrace")` 拿到的
是 libc 里的真函数，不经过任何 GOT。这是 GOT 方案的天花板。

**`HK_SPOOF_PRODUCT` 要开就得填全。** `ro.product.model` 改了但
`ro.build.fingerprint` 没跟着改，两者不自洽本身就是比原来更强的特征。

## 排查

```bash
sed -i 's/^HK_VERBOSE=.*/HK_VERBOSE=1/' /data/adb/hidekit/hidekit.conf
# 重启后
cat /data/adb/hidekit/hidekit.log
logcat -s HideKit
```

`got_patch: N slots patched` 里 N 是 0，说明目标进程一个符号都没命中 —— 大概率是
包名没匹配上，或者 App 的 so 加固过、符号被裁掉了。
