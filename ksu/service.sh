#!/system/bin/sh
MODDIR="${0%/*}"
PATCHED="$MODDIR/qca_cld3_qca6490.ko"
LOG="$MODDIR/swap.log"

[ -s "$PATCHED" ] || exit 0
CUR="$(cat /sys/module/qca6490/scmversion 2>/dev/null)"
[ "$CUR" = "gbeb81a40b3ea" ] || exit 0

REF="$(lsmod | awk '$1=="qca6490"{print $3}')"
if [ "$REF" = "0" ]; then
    if rmmod qca6490 && insmod "$PATCHED"; then
        echo "$(date '+%F %T') service.sh auto-swapped to $(cat /sys/module/qca6490/scmversion)" >>"$LOG"
    else
        echo "$(date '+%F %T') service.sh auto-swap failed" >>"$LOG"
    fi
fi
