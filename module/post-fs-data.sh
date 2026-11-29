#!/system/bin/sh
# HideKit — post-fs-data 阶段
#
# 为什么必须在这一阶段：ro.* 在 boot 完成后 property_service 就不再受理写入，
# 而绝大多数检测读的就是 ro.*，所以只能赶早。

MODDIR=${0%/*}
HK_DIR=/data/adb/hidekit

[ -f "$HK_DIR/hidekit.conf" ] && . "$HK_DIR/hidekit.conf"
[ -f "$MODDIR/common.sh" ] && . "$MODDIR/common.sh"

command -v resetprop >/dev/null 2>&1 || {
    echo "HideKit: resetprop not found, module inactive" > /dev/kmsg
    exit 0
}

hk_log "post-fs-data start"

hk_apply_qemu_props
hk_apply_build_props
hk_apply_verified_boot
hk_apply_product_props
hk_mask_qemu_dev

# 有些包会通过 init 服务名反查 root 方案，这些留着就是白送
hk_del init.svc.magisk
hk_del init.svc.magiskd
hk_del ro.magisk.version

hk_log "post-fs-data done"
