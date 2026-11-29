#!/system/bin/sh
# HideKit — 安装阶段

ui_print "- HideKit: 检查 zygisk 库"

FOUND=0
for abi in arm64-v8a armeabi-v7a x86_64 x86; do
    if [ -f "$MODPATH/zygisk/$abi.so" ]; then
        set_perm "$MODPATH/zygisk/$abi.so" 0 0 0644
        ui_print "  found zygisk/$abi.so"
        FOUND=1
    fi
done

if [ "$FOUND" = "0" ]; then
    ui_print "!! 这个包里只有源码，没有 zygisk/*.so"
    ui_print "!! 先按 README 编一次，把产物拷到 zygisk/<abi>.so"
    abort "!! 构建产物缺失，安装中止"
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644

for f in post-fs-data.sh service.sh common.sh uninstall.sh; do
    [ -f "$MODPATH/$f" ] && set_perm "$MODPATH/$f" 0 0 0755
done

mkdir -p /data/adb/hidekit
if [ ! -f /data/adb/hidekit/hidekit.conf ]; then
    if [ -f "$MODPATH/hidekit.conf.example" ]; then
        cp -f "$MODPATH/hidekit.conf.example" /data/adb/hidekit/hidekit.conf
    fi
fi
[ -f /data/adb/hidekit/hidekit.conf ] && set_perm /data/adb/hidekit/hidekit.conf 0 0 0600

ui_print "- 配置: /data/adb/hidekit/hidekit.conf"
ui_print "- 日志: /data/adb/hidekit/hidekit.log (HK_VERBOSE=1 才有)"
ui_print "- 改完目标包名后重启生效"
