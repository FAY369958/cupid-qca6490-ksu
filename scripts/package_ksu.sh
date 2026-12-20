#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PATCHED_KO="${1:-}"
MODULE_SYMVERS="${MODULE_SYMVERS:-}"

[[ -n "$PATCHED_KO" && -s "$PATCHED_KO" ]] || {
    echo "用法：MODULE_SYMVERS=/path/to/Module.symvers $0 /path/to/qca_cld3_qca6490.ko" >&2
    exit 1
}
[[ -n "$MODULE_SYMVERS" && -s "$MODULE_SYMVERS" ]] || {
    echo "必须通过 MODULE_SYMVERS 提供与当前构建匹配的完整 Module.symvers。" >&2
    exit 1
}

for tool in python3 modinfo modprobe sha256sum zip; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "缺少构建工具：$tool" >&2
        exit 1
    }
done

python3 "$ROOT/scripts/check_sources.py" --require-complete

field() {
    python3 "$ROOT/scripts/check_sources.py" --field "$1"
}

SYSTEM_VERSION="$(field system_version)"
KERNEL_RELEASE="$(field kernel_release)"
STOCK_SHA256="$(field stock_module_sha256)"
STOCK_VERMAGIC="$(field stock_module_vermagic)"
FIRMWARE_VERSION="$(field firmware_version)"
VERMAGIC="$(modinfo -F vermagic "$PATCHED_KO")"
MODULE_RELEASE="${VERMAGIC%% *}"
STOCK_MODULE_RELEASE="${STOCK_VERMAGIC%% *}"
PATCHED_SHA256="$(sha256sum "$PATCHED_KO" | awk '{print $1}')"

[[ "$MODULE_RELEASE" == "$STOCK_MODULE_RELEASE" ]] || {
    echo "模块 vermagic release 与原厂模块不匹配：$MODULE_RELEASE != $STOCK_MODULE_RELEASE" >&2
    exit 1
}

STAGING="$(mktemp -d "${TMPDIR:-/tmp}/cupid-qca6490-ksu.XXXXXX")"
trap 'rm -rf "$STAGING"' EXIT

modprobe --dump-modversions "$PATCHED_KO" >"$STAGING/module-versions.txt"
if ! awk '
    NR == FNR {
        if ($1 ~ /^0x/ && NF >= 2) available[$2] = $1
        next
    }
    $1 ~ /^0x/ && NF >= 2 {
        if (!($2 in available)) {
            printf "Module.symvers 缺少符号：%s\n", $2
            failed = 1
        } else if (available[$2] != $1) {
            printf "符号 CRC 不匹配：%s 模块=%s 内核=%s\n", $2, $1, available[$2]
            failed = 1
        }
    }
    END { exit failed ? 1 : 0 }
' "$MODULE_SYMVERS" "$STAGING/module-versions.txt"; then
    echo "模块符号版本校验失败，停止打包。" >&2
    exit 1
fi

cp -a "$ROOT/ksu/." "$STAGING/"
install -m 0644 "$PATCHED_KO" "$STAGING/qca_cld3_qca6490.ko"
cp "$ROOT/sources.json" "$STAGING/sources.json"
modinfo -F depends "$PATCHED_KO" >"$STAGING/module-dependencies.txt"

cat >"$STAGING/build-info.prop" <<EOF
system.version=$SYSTEM_VERSION
kernel.release=$KERNEL_RELEASE
firmware.version=$FIRMWARE_VERSION
stock.sha256=$STOCK_SHA256
stock.vermagic=$STOCK_VERMAGIC
patched.sha256=$PATCHED_SHA256
module.vermagic=$VERMAGIC
EOF

chmod 0755 "$STAGING/customize.sh" "$STAGING/post-fs-data.sh"
VERSION="$(sed -n 's/^version=//p' "$ROOT/ksu/module.prop" | head -n 1)"
mkdir -p "$ROOT/dist"
OUT="$ROOT/dist/cupid-qca6490-ksu-$VERSION.zip"
rm -f "$OUT"
(
    cd "$STAGING"
    zip -q -r "$OUT" . -x 'module-versions.txt'
)
sha256sum "$OUT"
printf '已生成研究模块包：%s\n' "$OUT"
