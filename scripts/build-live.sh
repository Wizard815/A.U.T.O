#!/usr/bin/env bash
# Build the A.U.T.O USB stick image: Alpine Linux (standard, x86_64) with the
# agent baked in, on one FAT32 partition that boots on BIOS and UEFI PCs and
# that any computer can open to read the reports.
#
#   scripts/build-live.sh [--config stick.yaml] [--out build/auto-live.img] [--size-mb 1024]
#
# --config is the file the hub's "Make a stick key" button gives you; it's
# copied to auto/agent.yaml on the stick (you can also drop it there later).
# Write the image with:  sudo dd if=build/auto-live.img of=/dev/sdX bs=4M conv=fsync
# or Rufus / balenaEtcher ("DD image" mode).
#
# Needs: go, curl, sha256sum, xorriso, mtools, syslinux, sfdisk, mkfs.vfat.
set -euo pipefail
cd "$(dirname "$0")/.."

ALPINE_VER=3.24.4
ALPINE_SHA=92e3e4e4c6b8e265a889278de2a633c0f1456ca52820952666ecb395c3d23582
ISO=alpine-standard-$ALPINE_VER-x86_64.iso
URL=https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VER%.*}/releases/x86_64/$ISO
# smartctl isn't on the standard ISO; its package and the two libraries it
# needs come from the same Alpine branch, pinned.
SMART_PKGS="smartmontools-7.5-r0 libstdc++-15.2.0-r5 libgcc-15.2.0-r5"

CONFIG=""
OUT=build/auto-live.img
SIZE=1024
while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG=$2; shift 2;;
    --out) OUT=$2; shift 2;;
    --size-mb) SIZE=$2; shift 2;;
    *) echo "unknown option $1"; exit 2;;
  esac
done
for t in go curl xorriso mcopy mformat syslinux sfdisk mkfs.vfat; do
  command -v "$t" >/dev/null || { echo "missing $t (apt install xorriso mtools syslinux syslinux-common dosfstools fdisk)"; exit 1; }
done
SYSLINUX_MODS=/usr/lib/syslinux/modules/bios
MBR=/usr/lib/syslinux/mbr/mbr.bin
[ -f "$MBR" ] || MBR=/usr/share/syslinux/mbr.bin
[ -d "$SYSLINUX_MODS" ] || SYSLINUX_MODS=/usr/share/syslinux

W=build/live
CACHE=build/cache
rm -rf "$W"; mkdir -p "$W/root" "$W/ovl" "$CACHE"

if [ ! -f "$CACHE/$ISO" ]; then
  echo "Downloading Alpine $ALPINE_VER"
  curl -fsSL -o "$CACHE/$ISO.part" "$URL" && mv "$CACHE/$ISO.part" "$CACHE/$ISO"
fi
echo "$ALPINE_SHA  $CACHE/$ISO" | sha256sum -c --quiet

echo "Building the agent"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$W/auto-agent" ./cmd/auto-agent

echo "Unpacking Alpine"
xorriso -osirrox on -indev "$CACHE/$ISO" -extract / "$W/root" >/dev/null 2>&1
chmod -R u+w "$W/root"

echo "Making the overlay"
cp -a live/overlay/. "$W/ovl/"
install -m 755 "$W/auto-agent" "$W/ovl/usr/local/bin/auto-agent"
# OpenRC runlevels (an overlay replaces Alpine's live defaults, so list them).
rl() { mkdir -p "$W/ovl/etc/runlevels/$1"; ln -sfn "/etc/init.d/$2" "$W/ovl/etc/runlevels/$1/$2"; }
for s in devfs dmesg mdev hwdrivers modloop; do rl sysinit $s; done
for s in hwclock modules sysctl hostname bootmisc syslog; do rl boot $s; done
for s in local chronyd; do rl default $s; done
for s in mount-ro killprocs savecache; do rl shutdown $s; done
# smartctl, best effort: the stick still works without it.
mkdir -p "$W/smart"
for p in $SMART_PKGS; do
  f="$CACHE/$p.apk"
  [ -f "$f" ] || curl -fsSL -o "$f" "https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VER%.*}/main/x86_64/${p//+/%2B}.apk" || { rm -f "$f"; echo "  (no $p: drive health will be skipped)"; continue; }
  tar -xzf "$f" -C "$W/smart" 2>/dev/null || true
done
if [ -x "$W/smart/usr/sbin/smartctl" ]; then
  install -D -m 755 "$W/smart/usr/sbin/smartctl" "$W/ovl/usr/sbin/smartctl"
  mkdir -p "$W/ovl/usr/lib"
  cp -a "$W"/smart/usr/lib/libstdc++.so.6* "$W"/smart/usr/lib/libgcc_s.so.1 "$W/ovl/usr/lib/"
  echo "  smartctl added"
fi
tar -C "$W/ovl" --owner=0 --group=0 -czf "$W/root/auto-live.apkovl.tar.gz" .

# Boot menus: one entry, straight in. vfat in the modules so the initramfs
# can read the FAT stick.
APPEND="modules=loop,squashfs,sd-mod,usb-storage,vfat,nls_cp437,nls_iso8859-1 quiet console=tty0 console=ttyS0,115200"
cat > "$W/root/boot/syslinux/syslinux.cfg" <<CFG
TIMEOUT 20
PROMPT 0
DEFAULT auto
LABEL auto
  KERNEL /boot/vmlinuz-lts
  INITRD /boot/initramfs-lts
  APPEND $APPEND
CFG
cat > "$W/root/boot/grub/grub.cfg" <<CFG
set timeout=2
menuentry "A.U.T.O live" {
  linux /boot/vmlinuz-lts $APPEND
  initrd /boot/initramfs-lts
}
CFG
# syslinux's .c32 modules must match the installer's version.
cp "$SYSLINUX_MODS"/*.c32 "$W/root/boot/syslinux/" 2>/dev/null || true
mkdir -p "$W/root/auto"
if [ -n "$CONFIG" ]; then cp "$CONFIG" "$W/root/auto/agent.yaml"; fi
cat > "$W/root/auto/README.txt" <<TXT
A.U.T.O live stick (Autonomous Upkeep & Troubleshooting Officer)

Put the hub's stick key file here as agent.yaml to have the stick report home.
Each PC it boots gets a folder under machines/ with its latest.json report.
AUTO-OFFLINE.txt holds the offline codes: paste them on the hub's Add page.
Nothing here holds Wi-Fi names or passwords.
TXT

echo "Writing $OUT ($SIZE MB)"
mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
truncate -s "${SIZE}M" "$OUT"
printf 'label: dos\nstart=2048, type=c, bootable\n' | sfdisk -q "$OUT"
OFF=$((2048*512))
PART_SECTORS=$(( SIZE*2048 - 2048 ))
mkfs.vfat -F 32 -n AUTO --offset 2048 "$OUT" $((PART_SECTORS/2)) >/dev/null
export MTOOLS_SKIP_CHECK=1
mcopy -s -i "$OUT@@$OFF" "$W/root"/* "$W/root"/.alpine-release ::/
syslinux --install --offset "$OFF" --directory /boot/syslinux "$OUT"
dd if="$MBR" of="$OUT" bs=440 count=1 conv=notrunc status=none
echo "Done: $OUT"
echo "Write it with: sudo dd if=$OUT of=/dev/sdX bs=4M conv=fsync   (or Rufus/Etcher in DD mode)"
