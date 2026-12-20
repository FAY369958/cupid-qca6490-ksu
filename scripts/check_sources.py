#!/usr/bin/env python3
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "sources.json"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
FIELD_MAP = {
    "system_version": ("current_device", "system_version"),
    "kernel_release": ("current_device", "kernel_release"),
    "firmware_version": ("current_device", "firmware_version"),
    "stock_module_sha256": ("current_device", "stock_module_sha256"),
    "stock_module_vermagic": ("current_device", "stock_module_vermagic"),
}


def value_at(data, path):
    value = data
    for key in path:
        value = value[key]
    return value


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-complete", action="store_true")
    parser.add_argument("--field", choices=sorted(FIELD_MAP))
    args = parser.parse_args()

    try:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"sources.json 读取失败：{exc}", file=sys.stderr)
        return 1

    errors = []
    if data.get("schema") != 1:
        errors.append("schema 必须为 1")
    if data.get("device", {}).get("codename") != "cupid":
        errors.append("目标设备必须为 cupid")
    if data.get("device", {}).get("wlan_chip") != "QCA6490":
        errors.append("目标无线芯片必须为 QCA6490")

    for section in ("kernel", "reference_poco_f5"):
        commit = data.get(section, {}).get("commit")
        if not nonempty(commit) or not COMMIT_RE.fullmatch(commit):
            errors.append(f"{section}.commit 必须是 40 位小写 Commit SHA")

    for section in ("qcacld", "common_dp", "fw_api"):
        commit = data.get(section, {}).get("commit")
        if commit is not None and (not nonempty(commit) or not COMMIT_RE.fullmatch(commit)):
            errors.append(f"{section}.commit 必须是 40 位小写 Commit SHA 或 null")

    stock_sha = data.get("current_device", {}).get("stock_module_sha256")
    if stock_sha is not None and (not nonempty(stock_sha) or not SHA256_RE.fullmatch(stock_sha)):
        errors.append("current_device.stock_module_sha256 必须是 64 位小写 SHA256 或 null")

    if errors:
        for error in errors:
            print(f"错误：{error}", file=sys.stderr)
        return 1

    if args.field:
        value = value_at(data, FIELD_MAP[args.field])
        if not nonempty(value):
            print(f"字段尚未填写：{args.field}", file=sys.stderr)
            return 1
        print(value)
        return 0

    required = [
        "current_device.system_version",
        "current_device.kernel_release",
        "current_device.firmware_version",
        "current_device.stock_module_sha256",
        "current_device.stock_module_vermagic",
        "kernel.repository",
        "kernel.commit",
        "qcacld.repository",
        "qcacld.commit",
        "common_dp.repository",
        "common_dp.commit",
        "fw_api.repository",
        "fw_api.commit",
    ]
    missing = []
    for path in required:
        value = value_at(data, tuple(path.split(".")))
        if not nonempty(value):
            missing.append(path)
    if data.get("kernel", {}).get("verified_against_current_device") is not True:
        missing.append("kernel.verified_against_current_device=true")

    if missing:
        print("源码与设备基线尚未锁定：")
        for item in missing:
            print(f"- {item}")
        if args.require_complete:
            return 1
    else:
        print("源码与当前设备基线已完整锁定。")

    print("sources.json 格式校验通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
