#!/system/bin/sh
# cupid 厂商 con_mode 被动监听测试；不发送帧，退出时恢复原 con_mode 和 Wi-Fi 开关。

IW="/data/data/com.termux/files/usr/bin/iw"
TCPDUMP="/data/data/com.termux/files/usr/bin/tcpdump"
TIMEOUT="/data/data/com.termux/files/usr/bin/timeout"
CON_MODE="/sys/module/qca6490/parameters/con_mode"
DRIVER_VERSION_PATH="/sys/kernel/qca6490/wlan/driver_version"
FW_VERSION_PATH="/sys/kernel/qca6490/wlan/fw/1/version"
EXPECTED_KERNEL="5.10.43-android12-9-gb8e472053352-ab8059253"
EXPECTED_DRIVER="5.2.0.252H"
OUT="/sdcard/Download/cupid-monitor-rx-$(date +%Y%m%d-%H%M%S)"
ORIGINAL_CON_MODE=""
WIFI_ON=""

fail() {
    printf '测试中止：%s\n' "$1" >&2
    exit 1
}

find_monitor_interface() {
    current=""
    while IFS= read -r line; do
        case "$line" in
            *"Interface "*)
                current="${line##*Interface }"
                ;;
            *"type monitor"*)
                printf '%s\n' "$current"
                return 0
                ;;
        esac
    done < "$1"
    return 1
}

# 该函数由 EXIT 和信号 trap 间接调用。
# shellcheck disable=SC2317
cleanup() {
    STATUS=$?
    RESTORE_FAILED=0
    trap - EXIT INT TERM HUP

    printf '\n正在恢复 con_mode=%s 和原 Wi-Fi 开关状态……\n' "$ORIGINAL_CON_MODE"
    /system/bin/ip link set wlan0 down >>"$OUT/restore.log" 2>&1
    if ! printf '%s\n' "$ORIGINAL_CON_MODE" >"$CON_MODE" 2>>"$OUT/restore.log"; then
        RESTORE_FAILED=1
    fi
    /system/bin/ip link set wlan0 up >>"$OUT/restore.log" 2>&1
    if [ "$WIFI_ON" = "1" ]; then
        /system/bin/svc wifi enable >>"$OUT/restore.log" 2>&1 || RESTORE_FAILED=1
    else
        /system/bin/svc wifi disable >>"$OUT/restore.log" 2>&1 || RESTORE_FAILED=1
    fi
    sleep 2

    "$IW" dev >"$OUT/restored-iw-dev.txt" 2>&1
    ACTUAL_CON_MODE="$(cat "$CON_MODE" 2>/dev/null)"
    ACTUAL_WIFI_ON="$(/system/bin/settings get global wifi_on 2>/dev/null)"
    {
        printf 'con_mode=%s\n' "$ACTUAL_CON_MODE"
        printf 'wifi_on=%s\n' "$ACTUAL_WIFI_ON"
    } >"$OUT/restored-state.txt"

    [ "$ACTUAL_CON_MODE" = "$ORIGINAL_CON_MODE" ] || RESTORE_FAILED=1
    [ "$ACTUAL_WIFI_ON" = "$WIFI_ON" ] || RESTORE_FAILED=1
    if [ "$RESTORE_FAILED" != "0" ]; then
        printf '恢复校验失败，请查看 %s/restore.log 和 restored-state.txt。\n' "$OUT" >&2
        STATUS=1
    else
        printf '恢复校验通过：con_mode=%s，wifi_on=%s。\n' "$ACTUAL_CON_MODE" "$ACTUAL_WIFI_ON"
    fi
    printf '测试文件：%s\n' "$OUT"
    printf '抓包文本可能包含 MAC 地址或无线网络名称，公开分享前请检查。\n'
    exit "$STATUS"
}

[ "$(id -u)" = "0" ] || fail "请通过 su -c 在 Root 环境运行。"
DEVICE_NAME="$(getprop ro.product.device)"
VENDOR_DEVICE="$(getprop ro.product.vendor.device)"
if [ "$DEVICE_NAME" != "cupid" ] && [ "$VENDOR_DEVICE" != "cupid" ]; then
    fail "仅允许在小米12 cupid 上运行。"
fi
[ "$(uname -r)" = "$EXPECTED_KERNEL" ] || fail "当前内核与已审计基线不一致。"
[ -x "$IW" ] || fail "未找到 Termux iw：$IW"
[ -x "$TCPDUMP" ] || fail "请先在 Termux 普通终端执行 pkg install tcpdump。"
[ -x "$TIMEOUT" ] || fail "请先在 Termux 普通终端执行 pkg install coreutils。"
[ -w "$CON_MODE" ] || fail "缺少可写的厂商 con_mode 节点。"
[ -d /sys/class/net/wlan0 ] || fail "未找到 wlan0。"
[ -r "$DRIVER_VERSION_PATH" ] || fail "无法读取驱动版本。"
[ "$(cat "$DRIVER_VERSION_PATH")" = "$EXPECTED_DRIVER" ] || fail "驱动版本与已审计基线不一致。"
[ -r "$FW_VERSION_PATH" ] || fail "无法读取固件版本。"
FW_INFO="$(cat "$FW_VERSION_PATH")"
case "$FW_INFO" in
    FW:2.0.0.2.51.0\ HW:*) ;;
    *) fail "固件版本与已审计基线不一致。" ;;
esac

ORIGINAL_CON_MODE="$(cat "$CON_MODE")"
[ "$ORIGINAL_CON_MODE" = "0" ] || fail "当前 con_mode 不是正常值 0，未做修改。"
WIFI_ON="$(/system/bin/settings get global wifi_on)"
case "$WIFI_ON" in
    0|1) ;;
    *) fail "无法确认原 Wi-Fi 开关状态。" ;;
esac

umask 022
mkdir -p "$OUT" || fail "无法创建测试目录：$OUT"
"$IW" dev >"$OUT/baseline-iw-dev.txt" 2>&1 || fail "无法记录初始无线接口状态。"
{
    printf 'con_mode=%s\n' "$ORIGINAL_CON_MODE"
    printf 'wifi_on=%s\n' "$WIFI_ON"
    printf 'driver_version=%s\n' "$(cat "$DRIVER_VERSION_PATH")"
    printf 'firmware=%s\n' "$FW_INFO"
} >"$OUT/baseline-state.txt"
CHANNEL="$(sed -n 's/^[[:space:]]*channel \([0-9][0-9]*\).*/\1/p' "$OUT/baseline-iw-dev.txt" | head -n 1)"
case "$CHANNEL" in
    ''|*[!0-9]*) fail "未能读取当前信道；请先连接自己的 Wi-Fi，再运行本脚本。" ;;
esac

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

printf '使用厂商 con_mode=4；随后仅被动抓包，不发送测试帧。\n'
/system/bin/svc wifi disable || fail "关闭 Android Wi-Fi 服务失败。"
sleep 2
/system/bin/ip link set wlan0 down || fail "无法停用 wlan0。"
printf '4\n' >"$CON_MODE" || fail "写入 con_mode=4 失败。"
[ "$(cat "$CON_MODE")" = "4" ] || fail "con_mode 未切换为 4。"
/system/bin/ip link set wlan0 up || fail "切换后无法启用 wlan0。"
sleep 2

"$IW" dev >"$OUT/monitor-iw-dev.txt" 2>&1 || fail "切换后无法读取无线接口。"
cat "$OUT/monitor-iw-dev.txt"
MON_IF="$(find_monitor_interface "$OUT/monitor-iw-dev.txt")"
[ -n "$MON_IF" ] || fail "con_mode 已切换，但 iw 未显示 monitor 接口。"
printf '检测到 Monitor 接口：%s；使用原连接信道：%s。\n' "$MON_IF" "$CHANNEL"

"$IW" dev "$MON_IF" set channel "$CHANNEL" >"$OUT/monitor-channel.txt" 2>&1 || fail "Monitor 信道设置失败。"
"$IW" dev "$MON_IF" info >"$OUT/monitor-info.txt" 2>&1 || fail "无法读取 Monitor 接口信息。"
cat "$OUT/monitor-info.txt"

printf '开始被动抓包；抓到 30 帧或抓包窗口结束后自动恢复。\n'
"$TIMEOUT" 45 "$TCPDUMP" -i "$MON_IF" -nn -e -vv -s 128 -c 30 >"$OUT/monitor-rx.txt" 2>&1
CAPTURE_STATUS=$?
{
    printf 'interface=%s\n' "$MON_IF"
    printf 'channel=%s\n' "$CHANNEL"
    printf 'capture_status=%s\n' "$CAPTURE_STATUS"
} >"$OUT/capture-status.txt"
"$IW" dev >"$OUT/monitor-iw-dev-final.txt" 2>&1

case "$CAPTURE_STATUS" in
    0) printf '抓包命令已完成；请查看 monitor-rx.txt 中的 radiotap 和 packets captured 统计。\n' ;;
    124) printf '抓包窗口已结束；请查看 monitor-rx.txt，区分未收到帧与抓包错误。\n' ;;
    *) printf '抓包命令返回状态 %s；请保留 monitor-rx.txt 中的错误。\n' "$CAPTURE_STATUS" ;;
esac
exit 0
