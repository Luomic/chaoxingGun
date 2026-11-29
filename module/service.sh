#!/system/bin/sh
# HideKit — late_start service 阶段
#
# 主要用途：post-fs-data 之后 system_server 会把一部分 ro.* 读走缓存，
# 个别漏网的属性在这里补一遍。另外等待 boot_completed 再写日志，避免刷屏。

MODDIR=${0%/*}
HK_DIR=/data/adb/hidekit

[ -f "$HK_DIR/hidekit.conf" ] && . "$HK_DIR/hidekit.conf"
[ -f "$MODDIR/common.sh" ] && . "$MODDIR/common.sh"

# 最多等 120 秒，别把开机拖住
i=0
while [ "$(getprop sys.boot_completed)" != "1" ]; do
    i=$((i + 1))
    [ "$i" -gt 120 ] && break
    sleep 1
done

hk_log "service start (boot_completed=$(getprop sys.boot_completed))"

hk_apply_build_props
hk_apply_verified_boot
hk_mask_qemu_dev

hk_log "service done"
