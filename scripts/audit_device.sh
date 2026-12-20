#!/system/bin/sh
# 在 cupid 手机 Root shell 中直接运行；只读取信息并写入 Download 审计目录。

if [ "$(id -u)" != "0" ]; then
    echo "请使用 MT 管理器或终端的 Root 环境运行本脚本。"
    exit 1
fi
if ! command -v getprop >/dev/null 2>&1; then
    echo "当前环境不是可用的 Android Root shell。"
    exit 1
fi

DEVICE_NAME="$(getprop ro.product.device)"
VENDOR_DEVICE="$(getprop ro.product.vendor.device)"
if [ "$DEVICE_NAME" != "cupid" ] && [ "$VENDOR_DEVICE" != "cupid" ]; then
    echo "设备不匹配：仅允许在小米12 cupid 上运行。"
    exit 1
fi

OUT="/sdcard/Download/cupid-qca6490-audit-$(date +%Y%m%d-%H%M%S)"
MODULE_PATH="/vendor_dlkm/lib/modules/qca_cld3_qca6490.ko"
umask 022
mkdir -p "$OUT" || {
    echo "无法创建审计目录：$OUT"
    exit 1
}

capture() {
    name="$1"
    shift
    if "$@" >"$OUT/$name" 2>&1; then
        printf '已采集：%s\n' "$name"
    else
        printf '采集失败（已保留错误输出）：%s\n' "$name"
    fi
}

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    elif command -v toybox >/dev/null 2>&1; then
        toybox sha256sum "$1"
    elif command -v busybox >/dev/null 2>&1; then
        busybox sha256sum "$1"
    else
        return 1
    fi
}

collect_properties() {
    for key in ro.product.device ro.product.vendor.device ro.build.version.incremental ro.build.fingerprint ro.vendor.build.fingerprint; do
        printf '%s=' "$key"
        getprop "$key"
    done
}

collect_wlan_versions() {
    for path in /sys/kernel/qca6490/wlan/driver_version /sys/kernel/qca6490/wlan/fw/*/version; do
        if [ -r "$path" ]; then
            printf '%s=' "$path"
            cat "$path"
            printf '\n'
        fi
    done
}

capture runtime.txt sh -c 'uname -a; uname -r; cat /proc/version'
capture properties.txt collect_properties
capture loaded-modules.txt cat /proc/modules
capture module-files.txt ls -la /vendor_dlkm/lib/modules
capture modules.dep cat /vendor_dlkm/lib/modules/modules.dep
capture modules.load cat /vendor_dlkm/lib/modules/modules.load
IW="iw"
if ! command -v "$IW" >/dev/null 2>&1 && [ -x /data/data/com.termux/files/usr/bin/iw ]; then
    IW="/data/data/com.termux/files/usr/bin/iw"
fi
capture iw-dev.txt "$IW" dev
capture iw-phy.txt "$IW" phy
capture wlan-sysfs.txt sh -c 'ls -la /sys/class/ieee80211; ls -la /sys/class/net'
capture wlan-version.txt collect_wlan_versions
capture dmesg.txt dmesg
capture pstore-files.txt ls -la /sys/fs/pstore

if [ -r /proc/config.gz ]; then
    if cp /proc/config.gz "$OUT/config.gz"; then
        if command -v zcat >/dev/null 2>&1; then
            zcat "$OUT/config.gz" >"$OUT/kernel-config.txt" 2>"$OUT/config-error.txt"
        elif command -v gzip >/dev/null 2>&1; then
            gzip -dc "$OUT/config.gz" >"$OUT/kernel-config.txt" 2>"$OUT/config-error.txt"
        elif command -v toybox >/dev/null 2>&1; then
            toybox zcat "$OUT/config.gz" >"$OUT/kernel-config.txt" 2>"$OUT/config-error.txt"
        fi
        if [ -s "$OUT/kernel-config.txt" ]; then
            echo "已采集：kernel-config.txt"
        else
            echo "已保留 config.gz；当前环境未能解压内核配置。"
        fi
    fi
else
    echo "当前内核未提供可读的 /proc/config.gz。"
fi

if [ -f "$MODULE_PATH" ]; then
    if cp "$MODULE_PATH" "$OUT/qca_cld3_qca6490.stock.ko"; then
        if hash_file "$OUT/qca_cld3_qca6490.stock.ko" >"$OUT/stock-module.sha256"; then
            echo "已复制原厂模块并记录 SHA256。"
        else
            echo "原厂模块已复制，但缺少可用的 SHA256 工具。"
        fi
        if command -v modinfo >/dev/null 2>&1; then
            modinfo "$OUT/qca_cld3_qca6490.stock.ko" >"$OUT/stock-module.modinfo" 2>&1
        elif command -v strings >/dev/null 2>&1; then
            strings "$OUT/qca_cld3_qca6490.stock.ko" | sed -n 's/^vermagic=//p' >"$OUT/stock-module.vermagic"
        fi
    fi
else
    echo "未找到历史原厂模块路径：$MODULE_PATH"
fi

if [ -s "$OUT/dmesg.txt" ]; then
    grep -iE 'qca6490|qcacld|cnss|wmi|htt|firmware|firmware assert' "$OUT/dmesg.txt" >"$OUT/firmware-hints.txt" 2>/dev/null || true
fi

PARENT="${OUT%/*}"
NAME="${OUT##*/}"
ARCHIVE=""
if command -v zip >/dev/null 2>&1; then
    if (cd "$PARENT" && zip -q -r "$OUT.zip" "$NAME"); then
        ARCHIVE="$OUT.zip"
    fi
elif command -v tar >/dev/null 2>&1; then
    if tar -czf "$OUT.tar.gz" -C "$PARENT" "$NAME"; then
        ARCHIVE="$OUT.tar.gz"
    fi
elif command -v toybox >/dev/null 2>&1; then
    if toybox tar -czf "$OUT.tar.gz" -C "$PARENT" "$NAME"; then
        ARCHIVE="$OUT.tar.gz"
    fi
fi

chmod -R a+rX "$OUT" 2>/dev/null || true
printf '\n审计目录：%s\n' "$OUT"
if [ -n "$ARCHIVE" ]; then
    chmod a+r "$ARCHIVE" 2>/dev/null || true
    printf '审计压缩包：%s\n' "$ARCHIVE"
else
    printf '未找到可用压缩工具，可使用 MT 管理器压缩该目录。\n'
fi
printf '日志可能包含设备或网络标识，公开分享前请先检查。\n'
