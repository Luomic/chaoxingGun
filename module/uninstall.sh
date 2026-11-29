#!/system/bin/sh
# HideKit — 卸载阶段
#
# 属性改动全部是内存态的，重启就没了，这里不需要还原。
# tmpfs 遮蔽的 /dev 节点同理，随命名空间销毁。
# 保留 /data/adb/hidekit 是为了留下 hidekit.log，方便排查；要彻底干净就自己删。

echo "HideKit: 已卸载。重启后属性与挂载改动全部失效。" > /dev/kmsg
