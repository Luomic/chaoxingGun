#!/system/bin/sh
# HideKit — 被 post-fs-data.sh / service.sh 共用的一组函数
# 只做属性读写和设备节点遮蔽，不碰文件删除

hk_log() {
    [ "${HK_VERBOSE:-0}" = "1" ] || return 0
    mkdir -p /data/adb/hidekit 2>/dev/null
    echo "[$(date '+%m-%d %H:%M:%S')] $*" >> /data/adb/hidekit/hidekit.log
}

# resetprop -n 走的是直接改属性共享内存区，能绕过 property_service 对 ro.* 的写入限制
hk_set() {
    [ -n "$1" ] || return 1
    resetprop -n "$1" "$2" 2>/dev/null && return 0
    resetprop "$1" "$2" 2>/dev/null && return 0
    hk_log "set $1=$2 failed"
    return 1
}

hk_del() {
    [ -n "$1" ] || return 1
    resetprop --delete "$1" 2>/dev/null
    return 0
}

hk_get() {
    getprop "$1" 2>/dev/null
}

# ---------- QEMU / 模拟器 ----------
hk_apply_qemu_props() {
    [ "${HK_HIDE_QEMU:-1}" = "1" ] || return 0

    # 这几个是 emulator 的铁证，直接删掉比置 0 更干净
    hk_del ro.kernel.qemu.gles
    hk_del ro.boot.qemu.avd_name
    hk_del ro.boot.qemu.prop
    hk_del ro.kernel.qemu.avd_name

    # 这两个留成 0：多数检测是字符串比 "1" 或 atoi，置 0 两种都过
    hk_set ro.kernel.qemu 0
    hk_set ro.boot.qemu 0

    # hardware 系列在 emulator 上是 goldfish/ranchu，真机是 SoC 名。
    # 没配 HK_HARDWARE 就不动，乱改会导致 SurfaceFlinger 起来失败。
    if [ -n "${HK_HARDWARE:-}" ]; then
        case "$(hk_get ro.hardware)" in
            *goldfish*|*ranchu*) hk_set ro.hardware "$HK_HARDWARE" ;;
        esac
        case "$(hk_get ro.boot.hardware)" in
            *goldfish*|*ranchu*) hk_set ro.boot.hardware "$HK_HARDWARE" ;;
        esac
    fi

    # 这三个只清掉明显是模拟器的值，真机上的 adreno/mali 之类不能碰
    for p in ro.hardware.egl ro.hardware.vulkan ro.hardware.gralloc; do
        case "$(hk_get "$p")" in
            *goldfish*|*ranchu*|*swiftshader*) hk_del "$p" ;;
        esac
    done

    [ -n "${HK_EGL:-}" ]     && hk_set ro.hardware.egl "$HK_EGL"
    [ -n "${HK_VULKAN:-}" ]  && hk_set ro.hardware.vulkan "$HK_VULKAN"
    [ -n "${HK_GRALLOC:-}" ] && hk_set ro.hardware.gralloc "$HK_GRALLOC"

    hk_log "qemu props done"
    return 0
}

# ---------- ro.build 系的 debug 特征 ----------
hk_apply_build_props() {
    [ "${HK_HARDEN_BUILD:-1}" = "1" ] || return 0

    hk_set ro.build.tags release-keys
    hk_set ro.build.type user
    hk_set ro.debuggable 0
    hk_set ro.secure 1
    hk_set ro.adb.secure 1
    hk_set ro.build.selinux 0

    # userdebug/eng 的 flavor 尾巴也是特征
    local flavor
    flavor=$(hk_get ro.build.flavor)
    case "$flavor" in
        *-userdebug) hk_set ro.build.flavor "${flavor%-userdebug}-user" ;;
        *-eng)       hk_set ro.build.flavor "${flavor%-eng}-user" ;;
    esac

    hk_log "build props done"
}

# ---------- 开机校验状态 ----------
hk_apply_verified_boot() {
    hk_set ro.boot.verifiedbootstate green
    hk_set ro.boot.flash.locked 1
    hk_set ro.boot.veritymode enforcing
    hk_set ro.boot.warranty_bit 0
    hk_set ro.warranty_bit 0
    hk_set ro.boot.vbmeta.device_state locked
    hk_log "verified boot props done"
}

# ---------- 机型伪装 ----------
hk_apply_product_props() {
    [ "${HK_SPOOF_PRODUCT:-0}" = "1" ] || return 0

    [ -n "${HK_PRODUCT_BRAND:-}" ]        && hk_set ro.product.brand "$HK_PRODUCT_BRAND"
    [ -n "${HK_PRODUCT_MANUFACTURER:-}" ] && hk_set ro.product.manufacturer "$HK_PRODUCT_MANUFACTURER"
    [ -n "${HK_PRODUCT_MODEL:-}" ]        && hk_set ro.product.model "$HK_PRODUCT_MODEL"
    [ -n "${HK_PRODUCT_DEVICE:-}" ]       && hk_set ro.product.device "$HK_PRODUCT_DEVICE"
    [ -n "${HK_PRODUCT_NAME:-}" ]         && hk_set ro.product.name "$HK_PRODUCT_NAME"
    [ -n "${HK_BUILD_DESCRIPTION:-}" ]    && hk_set ro.build.description "$HK_BUILD_DESCRIPTION"
    [ -n "${HK_BUILD_FLAVOR:-}" ]         && hk_set ro.build.flavor "$HK_BUILD_FLAVOR"

    # Fingerprint 必须和上面几项自洽，否则反而多一个特征
    if [ -n "${HK_BUILD_FINGERPRINT:-}" ]; then
        hk_set ro.build.fingerprint "$HK_BUILD_FINGERPRINT"
        hk_set ro.system.build.fingerprint "$HK_BUILD_FINGERPRINT"
        hk_set ro.vendor.build.fingerprint "$HK_BUILD_FINGERPRINT"
        hk_set ro.bootimage.build.fingerprint "$HK_BUILD_FINGERPRINT"
    fi
    hk_log "product props done"
}

# ---------- QEMU 设备节点遮蔽 ----------
# /dev 是 devtmpfs，节点删不掉；只能拿 tmpfs 盖一层。
# 盖住之后 open() 会拿到一个空目录类型，和权限拒绝不一样，但都不是 ENODEV。
hk_mask_qemu_dev() {
    [ "${HK_HIDE_QEMU_DEV:-1}" = "1" ] || return 0

    for n in /dev/qemu_pipe /dev/goldfish_pipe /dev/qemu_props /dev/socket/qemud /dev/qemu_trace; do
        [ -e "$n" ] || continue
        mount -t tmpfs hidekit "$n" 2>/dev/null && hk_log "masked $n"
    done
}
