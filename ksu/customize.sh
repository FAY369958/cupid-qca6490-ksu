#!/system/bin/sh

[ -n "${MODPATH:-}" ] || abort "无法确定模块安装目录。"
INFO="$MODPATH/build-info.prop"
TARGET="/vendor_dlkm/lib/modules/qca_cld3_qca6490.ko"
PATCHED="$MODPATH/qca_cld3_qca6490.ko"

get_value() {
    sed -n "s/^$1=//p" "$INFO" | head -n 1
}

[ -f "$INFO" ] || abort "缺少 build-info.prop；这不是可安装的研究构建。"
[ -s "$PATCHED" ] || abort "缺少编译后的 qca_cld3_qca6490.ko。"

DEVICE_NAME="$(getprop ro.product.device)"
VENDOR_DEVICE="$(getprop ro.product.vendor.device)"
if [ "$DEVICE_NAME" != "cupid" ] && [ "$VENDOR_DEVICE" != "cupid" ]; then
    abort "设备不匹配：仅允许 cupid。"
fi

[ "$(uname -m)" = "aarch64" ] || abort "CPU 架构不匹配：仅允许 aarch64。"
[ "$(uname -r)" = "$(get_value kernel.release)" ] || abort "当前内核 release 与构建基线不匹配。"
[ "$(getprop ro.build.version.incremental)" = "$(get_value system.version)" ] || abort "当前系统版本与构建基线不匹配。"
[ -f "$TARGET" ] || abort "未找到原厂 QCA6490 模块路径。"
command -v sha256sum >/dev/null 2>&1 || abort "安装环境缺少 sha256sum。"

CURRENT_STOCK_SHA="$(sha256sum "$TARGET")"
CURRENT_STOCK_SHA="${CURRENT_STOCK_SHA%% *}"
[ "$CURRENT_STOCK_SHA" = "$(get_value stock.sha256)" ] || abort "当前原厂模块 SHA256 不匹配，已停止安装。"

CURRENT_PATCHED_SHA="$(sha256sum "$PATCHED")"
CURRENT_PATCHED_SHA="${CURRENT_PATCHED_SHA%% *}"
[ "$CURRENT_PATCHED_SHA" = "$(get_value patched.sha256)" ] || abort "包内补丁模块 SHA256 校验失败。"

set_perm "$PATCHED" 0 0 0644
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755

ui_print "设备、系统、内核与模块哈希检查通过。"
ui_print "本包只替换驱动研究路径，不代表 Monitor Raw TX 已成功。"
