#!/data/data/com.termux/files/usr/bin/python3
# cupid QCA6490 有限主动 Raw TX 测试：最多 3 个普通 Data 帧，退出时恢复原无线状态。

import errno
import json
import os
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import time

IW = "/data/data/com.termux/files/usr/bin/iw"
IP = "/system/bin/ip"
SVC = "/system/bin/svc"
SETTINGS = "/system/bin/settings"
GETPROP = "/system/bin/getprop"
CON_MODE = "/sys/module/qca6490/parameters/con_mode"
DRIVER_VERSION_PATH = "/sys/kernel/qca6490/wlan/driver_version"
FW_VERSION_PATH = "/sys/kernel/qca6490/wlan/fw/1/version"
EXPECTED_SYSTEM = "V13.0.28.0.SLCCNXM"
EXPECTED_KERNEL = "5.10.43-android12-9-gb8e472053352-ab8059253"
EXPECTED_DRIVER = "5.2.0.252H"
EXPECTED_FW_PREFIX = "FW:2.0.0.2.51.0 HW:"
ARPHRD_IEEE80211_RADIOTAP = 803
ETH_P_ALL = 0x0003
FRAME_COUNT = 3
FRAME_INTERVAL = 0.25
COMMAND_TIMEOUT = 8
SEND_TIMEOUT = 2
ACK_TIMEOUT = 0.75
WATCHDOG_SECONDS = 30


class TestFailure(RuntimeError):
    pass


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read().strip()


def run_command(args, timeout=COMMAND_TIMEOUT):
    try:
        process = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise TestFailure("命令超过 %s 秒：%s" % (timeout, " ".join(args))) from exc
    return process.returncode, process.stdout.strip()


def checked_command(args):
    status, output = run_command(args)
    if status != 0:
        raise TestFailure(
            "命令失败（状态 %s）：%s\n%s" % (status, " ".join(args), output)
        )
    return output


def parse_iw_dev(text):
    interfaces = {}
    current = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Interface "):
            current = stripped.split(None, 1)[1]
            interfaces[current] = {"name": current}
        elif current is not None and stripped.startswith("type "):
            interfaces[current]["type"] = stripped.split(None, 1)[1]
        elif current is not None and stripped.startswith("addr "):
            interfaces[current]["address"] = stripped.split(None, 1)[1].lower()
        elif current is not None and stripped.startswith("channel "):
            match = re.match(r"channel\s+([0-9]+)\b", stripped)
            if match:
                interfaces[current]["channel"] = int(match.group(1))
    return interfaces


def valid_source_mac(address):
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", address or ""):
        return False
    octets = [int(part, 16) for part in address.split(":")]
    return octets[0] & 1 == 0 and any(octets) and any(value != 255 for value in octets)


def read_tx_stats(interface):
    stats = {}
    base = "/sys/class/net/%s/statistics" % interface
    for name in ("tx_packets", "tx_bytes", "tx_errors", "tx_dropped"):
        try:
            stats[name] = int(read_text(os.path.join(base, name)))
        except (OSError, ValueError):
            stats[name] = None
    return stats


def build_frame(source, access_point, run_id, index):
    # 不附带 FCS；radiotap 仅含标准 8 字节头，由驱动/固件处理空口发送参数。
    radiotap = struct.pack("<BBHI", 0, 0, 8, 0)
    frame_control = 0x0108  # Data + ToDS；RA/DA 均为当前自家 AP，非 deauth。
    sequence = (int(time.time() * 1000) + index) & 0x0FFF
    header = (
        struct.pack("<HH", frame_control, 0)
        + access_point
        + source
        + access_point
        + struct.pack("<H", sequence << 4)
    )
    llc_snap = bytes.fromhex("aaaa0300000088b5")  # 本地实验 EtherType 0x88B5。
    payload = ("CUPID-QCA6490-RAWTX:%s:%d" % (run_id, index + 1)).encode("ascii")
    return radiotap + header + llc_snap + payload, sequence


def wait_for_ack(sock, source):
    deadline = time.monotonic() + ACK_TIMEOUT
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        readable, _, _ = select.select([sock], [], [], remaining)
        if not readable:
            return None
        packet, address = sock.recvfrom(65535)
        if len(address) > 2 and address[2] == getattr(socket, "PACKET_OUTGOING", 4):
            continue
        if len(packet) < 12:
            continue
        radiotap_length = struct.unpack_from("<H", packet, 2)[0]
        if radiotap_length < 8 or len(packet) < radiotap_length + 10:
            continue
        frame_control = struct.unpack_from("<H", packet, radiotap_length)[0]
        if frame_control & 0x00FC != 0x00D4:  # 802.11 Control / ACK。
            continue
        if packet[radiotap_length + 4:radiotap_length + 10] != source:
            continue
        return {
            "length": len(packet),
            "radiotap_length": radiotap_length,
            "hex": packet.hex(),
        }


def write_json(path, result):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")


def restore_wireless(original_con_mode, original_wifi_on, out_dir):
    log = []
    restored = {"ok": True}

    def record(message):
        log.append(message)

    def restore_command(args, required=True):
        try:
            status, output = run_command(args)
        except Exception as exc:
            restored["ok"] = False
            record("超时或异常：%s：%s" % (" ".join(args), exc))
            return None
        record("$ %s\n状态=%s\n%s" % (" ".join(args), status, output))
        if required and status != 0:
            restored["ok"] = False
        return output

    restore_command([IP, "link", "set", "wlan0", "down"])
    try:
        with open(CON_MODE, "w", encoding="ascii") as handle:
            handle.write(original_con_mode + "\n")
        record("已写入 con_mode=%s" % original_con_mode)
    except OSError as exc:
        restored["ok"] = False
        record("恢复 con_mode 失败：%s" % exc)

    restore_command([IP, "link", "set", "wlan0", "up"])
    wifi_action = "enable" if original_wifi_on == "1" else "disable"
    restore_command([SVC, "wifi", wifi_action])
    time.sleep(2)

    try:
        restored["con_mode"] = read_text(CON_MODE)
    except OSError as exc:
        restored["con_mode"] = None
        restored["ok"] = False
        record("读取恢复后的 con_mode 失败：%s" % exc)

    wifi_output = restore_command([SETTINGS, "get", "global", "wifi_on"], required=False)
    restored["wifi_on"] = wifi_output.strip() if wifi_output is not None else None
    restored["iw_dev"] = restore_command([IW, "dev"], required=False)

    if restored["con_mode"] != original_con_mode:
        restored["ok"] = False
    if restored["wifi_on"] != original_wifi_on:
        restored["ok"] = False
    restored["expected_con_mode"] = original_con_mode
    restored["expected_wifi_on"] = original_wifi_on

    with open(os.path.join(out_dir, "restore.log"), "w", encoding="utf-8") as handle:
        handle.write("\n\n".join(log) + "\n")
    return restored


def error_text(exc):
    if isinstance(exc, OSError):
        name = errno.errorcode.get(exc.errno, "unknown") if exc.errno else "unknown"
        return "%s (errno=%s): %s" % (name, exc.errno, exc)
    return str(exc)


def signal_handler(signum, _frame):
    name = signal.Signals(signum).name
    raise TestFailure("收到 %s，停止测试并恢复。" % name)


def main():
    timestamp = time.strftime("%Y%m%d-%H%M%S")
    out_dir = "/sdcard/Download/cupid-raw-tx-%s-%s" % (timestamp, os.getpid())
    os.makedirs(out_dir, mode=0o755, exist_ok=False)
    result_path = os.path.join(out_dir, "result.json")
    run_id = secrets.token_hex(6)
    result = {
        "schema": 1,
        "test": "cupid_qca6490_af_packet_radiotap_data_tx_ap_ack",
        "run_id": run_id,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "frame_limit": FRAME_COUNT,
        "frame_type": "802.11 Data ToDS to current own AP + LLC/SNAP EtherType 0x88B5",
        "radiotap_length": 8,
        "fcs_appended": False,
        "deauth_sent": False,
        "ota_verified": False,
        "ota_note": "仅以自家 AP 发给本次随机源 MAC 的匹配 ACK 作为 OTA 证据；send() 和 tx_packets 均不是 OTA 证据。",
        "frames": [],
        "restore_required": False,
    }
    sock = None
    monitor_interface = None
    exit_code = 0

    print("测试目录：%s" % out_dir)
    print("最多向当前自家 AP 发送 3 个单播 Data 帧；每帧仅等待 0.75 秒 ACK，不发送 deauth。")

    try:
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM):
            signal.signal(signum, signal_handler)

        if os.geteuid() != 0:
            raise TestFailure("请通过 su -c 在 Root 环境运行。")
        device = checked_command([GETPROP, "ro.product.device"])
        vendor_device = checked_command([GETPROP, "ro.product.vendor.device"])
        if device != "cupid" and vendor_device != "cupid":
            raise TestFailure("仅允许在小米12 cupid 上运行。")
        system_version = checked_command([GETPROP, "ro.build.version.incremental"])
        if system_version != EXPECTED_SYSTEM:
            raise TestFailure("系统版本与已审计基线不一致：%s" % system_version)
        if os.uname().release != EXPECTED_KERNEL:
            raise TestFailure("当前内核与已审计基线不一致：%s" % os.uname().release)
        if not os.path.isfile(IW) or not os.access(IW, os.X_OK):
            raise TestFailure("未找到 Termux iw：%s" % IW)
        if not os.path.isdir("/sys/class/net/wlan0"):
            raise TestFailure("未找到 wlan0。")
        if not os.access(CON_MODE, os.W_OK):
            raise TestFailure("缺少可写的厂商 con_mode 节点。")
        driver_version = read_text(DRIVER_VERSION_PATH)
        if driver_version != EXPECTED_DRIVER:
            raise TestFailure("驱动版本与已审计基线不一致：%s" % driver_version)
        firmware = read_text(FW_VERSION_PATH)
        if not firmware.startswith(EXPECTED_FW_PREFIX):
            raise TestFailure("固件版本与已审计基线不一致：%s" % firmware)
        original_con_mode = read_text(CON_MODE)
        if original_con_mode != "0":
            raise TestFailure("当前 con_mode 不是正常值 0，未做修改。")
        original_wifi_on = checked_command([SETTINGS, "get", "global", "wifi_on"])
        if original_wifi_on not in ("0", "1"):
            raise TestFailure("无法确认原 Wi-Fi 开关状态。")

        baseline_iw = checked_command([IW, "dev"])
        baseline_link = checked_command([IW, "dev", "wlan0", "link"])
        interfaces = parse_iw_dev(baseline_iw)
        baseline_channel = interfaces.get("wlan0", {}).get("channel")
        if baseline_channel is None:
            raise TestFailure("未读取到 wlan0 当前信道；请先连接自己的 Wi-Fi 再运行。")
        ap_match = re.search(r"Connected to\s+([0-9a-fA-F:]{17})", baseline_link)
        if not ap_match:
            raise TestFailure("未读取到当前自家 AP 的 BSSID；请先连接 Wi-Fi 再运行。")
        ap_text = ap_match.group(1).lower()
        if not valid_source_mac(ap_text):
            raise TestFailure("当前 AP BSSID 不是有效单播地址。")
        access_point = bytes.fromhex(ap_text.replace(":", ""))
        baseline_source = interfaces.get("wlan0", {}).get("address")
        result.update(
            {
                "device": device,
                "vendor_device": vendor_device,
                "system_version": system_version,
                "kernel_release": os.uname().release,
                "driver_version": driver_version,
                "firmware": firmware,
                "original_con_mode": original_con_mode,
                "original_wifi_on": original_wifi_on,
                "baseline_iw_dev": baseline_iw,
                "baseline_link": baseline_link,
                "channel": baseline_channel,
                "access_point_mac": ap_text,
            }
        )
        write_json(result_path, result)

        result["restore_required"] = True
        signal.alarm(WATCHDOG_SECONDS)
        checked_command([SVC, "wifi", "disable"])
        time.sleep(2)
        checked_command([IP, "link", "set", "wlan0", "down"])
        with open(CON_MODE, "w", encoding="ascii") as handle:
            handle.write("4\n")
        if read_text(CON_MODE) != "4":
            raise TestFailure("con_mode 未切换为 4。")
        checked_command([IP, "link", "set", "wlan0", "up"])
        time.sleep(2)

        monitor_iw = checked_command([IW, "dev"])
        result["monitor_iw_dev"] = monitor_iw
        monitor_names = [
            name for name, info in parse_iw_dev(monitor_iw).items()
            if info.get("type") == "monitor"
        ]
        if len(monitor_names) != 1:
            raise TestFailure("预期一个 Monitor 接口，实际为：%s" % monitor_names)
        monitor_interface = monitor_names[0]
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", monitor_interface):
            raise TestFailure("Monitor 接口名异常：%r" % monitor_interface)
        if not os.path.isdir("/sys/class/net/%s" % monitor_interface):
            raise TestFailure("Monitor 接口未出现在 sysfs：%s" % monitor_interface)
        result["monitor_interface"] = monitor_interface

        checked_command([IP, "link", "set", monitor_interface, "up"])
        result["set_channel_output"] = checked_command(
            [IW, "dev", monitor_interface, "set", "channel", str(baseline_channel)]
        )
        result["monitor_info"] = checked_command([IW, "dev", monitor_interface, "info"])
        hardware_type = int(read_text("/sys/class/net/%s/type" % monitor_interface))
        result["sysfs_hardware_type"] = hardware_type
        if hardware_type != ARPHRD_IEEE80211_RADIOTAP:
            raise TestFailure(
                "接口 ARPHRD=%s，不是 RADIOTAP(803)，未发送任何帧。" % hardware_type
            )

        source_text = read_text("/sys/class/net/%s/address" % monitor_interface).lower()
        source_origin = "monitor_sysfs"
        if not valid_source_mac(source_text) and valid_source_mac(baseline_source):
            source_text = baseline_source
            source_origin = "baseline_wlan0_iw"
        if not valid_source_mac(source_text):
            raise TestFailure("无法取得有效的本机单播源 MAC，未发送任何帧。")
        source = bytes.fromhex(source_text.replace(":", ""))
        result["source_mac"] = source_text
        result["source_mac_origin"] = source_origin

        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock.settimeout(SEND_TIMEOUT)
        sock.bind((monitor_interface, socket.htons(ETH_P_ALL)))
        socket_name = sock.getsockname()
        result["socket_hardware_type"] = socket_name[3]
        if socket_name[3] != ARPHRD_IEEE80211_RADIOTAP:
            raise TestFailure("AF_PACKET 绑定后的 hatype 不是 RADIOTAP(803)，未发送任何帧。")

        result["tx_statistics_before"] = read_tx_stats(monitor_interface)
        write_json(result_path, result)
        for index in range(FRAME_COUNT):
            frame, sequence = build_frame(source, access_point, run_id, index)
            frame_result = {
                "index": index + 1,
                "sequence": sequence,
                "length": len(frame),
                "hex": frame.hex(),
                "attempted": True,
                "send_ok": False,
            }
            result["frames"].append(frame_result)
            started = time.monotonic()
            try:
                sent = sock.send(frame)
            except OSError as exc:
                frame_result["error"] = error_text(exc)
                write_json(result_path, result)
                raise TestFailure(
                    "第 %d 帧 AF_PACKET send() 失败：%s" % (index + 1, error_text(exc))
                ) from exc
            frame_result["send_return"] = sent
            frame_result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
            frame_result["send_ok"] = sent == len(frame)
            write_json(result_path, result)
            if sent != len(frame):
                raise TestFailure("第 %d 帧发生短写：%s/%s" % (index + 1, sent, len(frame)))
            frame_result["ack"] = wait_for_ack(sock, source)
            write_json(result_path, result)
            print(
                "第 %d 帧：send()=%d/%d，匹配 ACK=%s"
                % (index + 1, sent, len(frame), "是" if frame_result["ack"] else "否")
            )
            if index + 1 < FRAME_COUNT:
                time.sleep(FRAME_INTERVAL)

        result["tx_statistics_after"] = read_tx_stats(monitor_interface)
        signal.alarm(0)
    except Exception as exc:
        exit_code = 1
        result["error_type"] = type(exc).__name__
        result["error"] = error_text(exc)
        print("测试停止：%s" % error_text(exc), file=sys.stderr)
    finally:
        signal.alarm(0)
        if monitor_interface and "tx_statistics_before" in result:
            result.setdefault("tx_statistics_after", read_tx_stats(monitor_interface))
        if sock is not None:
            sock.close()
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(signum, signal.SIG_IGN)
        if result["restore_required"]:
            result["restore"] = restore_wireless(
                result["original_con_mode"], result["original_wifi_on"], out_dir
            )
            if not result["restore"]["ok"]:
                exit_code = 2

    accepted = sum(frame.get("send_ok") is True for frame in result["frames"])
    acknowledged = sum(frame.get("ack") is not None for frame in result["frames"])
    attempted = sum(frame.get("attempted") is True for frame in result["frames"])
    before = result.get("tx_statistics_before", {}).get("tx_packets")
    after = result.get("tx_statistics_after", {}).get("tx_packets")
    delta = after - before if before is not None and after is not None else None
    result["assessment"] = {
        "attempted_frames": attempted,
        "send_calls_accepted": accepted,
        "matching_ap_acks": acknowledged,
        "tx_packets_before": before,
        "tx_packets_after": after,
        "tx_packets_delta": delta,
        "tx_counter_advanced": delta is not None and delta > 0,
        "ota_verified": acknowledged > 0,
    }
    result["ota_verified"] = acknowledged > 0
    if result.get("restore", {}).get("ok") is False:
        result["status"] = "restore_failed"
    elif accepted == FRAME_COUNT and acknowledged > 0:
        result["status"] = "ota_ap_ack_verified"
    elif accepted == FRAME_COUNT:
        result["status"] = "host_tx_completed_ota_unverified"
    else:
        result["status"] = "failed"
    result["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    write_json(result_path, result)

    print("发送调用接受：%d/%d；匹配 AP ACK：%d；tx_packets 增量：%s" % (accepted, FRAME_COUNT, acknowledged, delta))
    if result.get("restore"):
        print("自动恢复：%s" % ("通过" if result["restore"]["ok"] else "失败，请查看 restore.log"))
    if acknowledged > 0:
        print("空口注入：已收到自家 AP 对本次随机源 MAC 的 ACK，OTA 得到确认。")
    else:
        print("空口注入：未收到匹配 ACK，本次不能确认 OTA；这不等于已证明发送失败。")
    print("结果文件：%s" % result_path)
    print("结果含本机 MAC 和测试帧，公开分享前请检查。")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
