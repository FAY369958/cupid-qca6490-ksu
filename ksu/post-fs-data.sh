#!/system/bin/sh

MODDIR="${0%/*}"
INFO="$MODDIR/build-info.prop"
TARGET="/vendor_dlkm/lib/modules/qca_cld3_qca6490.ko"
PATCHED="$MODDIR/qca_cld3_qca6490.ko"
LOG="$MODDIR/swap.log"

get_value() {
    sed -n "s/^$1=//p" "$INFO" | head -n 1
}

log() {
    printf '%s %s\n' "$(date '+%F %T')" "$*" >>"$LOG"
}

: >"$LOG"
[ -f "$INFO" ] || exit 1
[ -s "$PATCHED" ] || {
    log "缺少补丁模块，未执行替换。"
    exit 1
}

DEVICE_NAME="$(getprop ro.product.device)"
VENDOR_DEVICE="$(getprop ro.product.vendor.device)"
if [ "$DEVICE_NAME" != "cupid" ] && [ "$VENDOR_DEVICE" != "cupid" ]; then
    log "设备不是 cupid，未执行替换。"
    exit 1
fi

if [ "$(uname -r)" != "$(get_value kernel.release)" ]; then
    log "内核 release 不匹配，未执行替换。"
    exit 1
fi
if [ "$(getprop ro.build.version.incremental)" != "$(get_value system.version)" ]; then
    log "系统版本不匹配，未执行替换。"
    exit 1
fi
if [ ! -f "$TARGET" ]; then
    log "未找到原厂模块，未执行替换。"
    exit 1
fi
if [ -d /sys/module/qca_cld3_qca6490 ]; then
    log "QCA6490 驱动已在 post-fs-data 前加载；未替换运行中的驱动。"
    exit 1
fi

CURRENT_STOCK_SHA="$(sha256sum "$TARGET")"
CURRENT_STOCK_SHA="${CURRENT_STOCK_SHA%% *}"
if [ "$CURRENT_STOCK_SHA" != "$(get_value stock.sha256)" ]; then
    log "原厂模块 SHA256 已变化，未执行替换。"
    exit 1
fi
CURRENT_PATCHED_SHA="$(sha256sum "$PATCHED")"
CURRENT_PATCHED_SHA="${CURRENT_PATCHED_SHA%% *}"
if [ "$CURRENT_PATCHED_SHA" != "$(get_value patched.sha256)" ]; then
    log "补丁模块 SHA256 不匹配，未执行替换。"
    exit 1
fi

if mount --bind "$PATCHED" "$TARGET"; then
    log "补丁模块 bind mount 已建立；仍需检查实际加载、固件和空口结果。"
else
    log "bind mount 失败，未执行驱动卸载或强制加载。"
    exit 1
fi
