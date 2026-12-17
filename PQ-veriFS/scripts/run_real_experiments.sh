#!/usr/bin/env bash
set -euo pipefail

# CRITICAL: Place loopback images on REAL physical microSD (/dev/mmcblk0p2), NEVER /tmp (tmpfs)!
BASE="/home/bigdatalab/skim/.pqverifs_fs_exp"
MNT_DEF="$BASE/mnt_ext4_256"
MNT_EA="$BASE/mnt_ext4_ea"
MNT_512="$BASE/mnt_ext4_512"

LOOP_DEF=""
LOOP_EA=""
LOOP_512=""
ORIG_GOV=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo "ondemand")

cleanup() {
    set +e
    sync
    umount "$MNT_DEF" 2>/dev/null
    umount "$MNT_EA"  2>/dev/null
    umount "$MNT_512" 2>/dev/null
    [ -n "$LOOP_DEF" ] && losetup -d "$LOOP_DEF" 2>/dev/null
    [ -n "$LOOP_EA"  ] && losetup -d "$LOOP_EA"  2>/dev/null
    [ -n "$LOOP_512" ] && losetup -d "$LOOP_512" 2>/dev/null
    rm -rf "$BASE"
    for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
        echo "$ORIG_GOV" > "$g" 2>/dev/null || true
    done
}
trap cleanup EXIT

# Lock all 4 Cortex-A76 cores to performance governor (2.4 GHz fixed) to eliminate DVFS jitter
for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
    echo performance > "$g"
done
echo "[Setup] CPU governor locked to: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor) @ $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq) kHz"

# Verify raw microSD direct sequential read speed
echo "[Setup] Measuring raw microSD (/dev/mmcblk0) direct sequential read bandwidth..."
dd if=/dev/mmcblk0 of=/dev/null iflag=direct bs=1M count=256 2>&1 | tail -n 1

rm -rf "$BASE"
mkdir -p "$MNT_DEF" "$MNT_EA" "$MNT_512"

# Pre-allocate real physical blocks on microSD (non-sparse!) so direct-IO writes hit physical media
echo "[Setup] Pre-allocating three 256 MiB loopback images on /dev/mmcblk0p2..."
dd if=/dev/zero of="$BASE/ext4_256.img" bs=1M count=256 conv=fsync status=none
dd if=/dev/zero of="$BASE/ext4_ea.img"  bs=1M count=256 conv=fsync status=none
dd if=/dev/zero of="$BASE/ext4_512.img" bs=1M count=256 conv=fsync status=none

mkfs.ext4 -q -F -I 256 -b 4096 "$BASE/ext4_256.img"
mkfs.ext4 -q -F -I 256 -b 4096 -O ea_inode "$BASE/ext4_ea.img"
mkfs.ext4 -q -F -I 512 -b 4096 "$BASE/ext4_512.img"

# CRITICAL: Attach with --direct-io=on (dio=1) to eliminate host double-caching!
LOOP_DEF=$(losetup --direct-io=on --find --show "$BASE/ext4_256.img")
LOOP_EA=$(losetup  --direct-io=on --find --show "$BASE/ext4_ea.img")
LOOP_512=$(losetup --direct-io=on --find --show "$BASE/ext4_512.img")

echo "[Setup] Loop DIO verify: $(basename $LOOP_EA) dio=$(cat /sys/block/$(basename $LOOP_EA)/loop/dio)"
dd if="$LOOP_EA" of=/dev/null iflag=direct bs=1M count=64 2>&1 | tail -n 1

mount -o noatime "$LOOP_DEF" "$MNT_DEF"
mount -o noatime "$LOOP_EA"  "$MNT_EA"
mount -o noatime "$LOOP_512" "$MNT_512"

DEV_EA=$(basename "$LOOP_EA")
DEV_512=$(basename "$LOOP_512")

/home/bigdatalab/skim/PQ-veriFS/bench_rigorous "$MNT_DEF" "$MNT_EA" "$MNT_512" "$DEV_EA" "$DEV_512"
chown -R bigdatalab:bigdatalab /home/bigdatalab/skim/PQ-veriFS/results/rigorous
