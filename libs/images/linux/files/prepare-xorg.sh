#!/usr/bin/env bash
set -euo pipefail

# The VM kernel supplies the device. Wait for the udev rule before starting
# Xorg. The driver briefly uses the device owner's filesystem identity to open it.
modprobe uinput
udevadm trigger --settle --action=add --subsystem-match=misc --sysname-match=uinput
if ! runuser -u cua-uinput -- test -w /dev/uinput ||
   runuser -u cua -- test -w /dev/uinput; then
    echo "/dev/uinput is not restricted to cua-uinput" >&2
    exit 1
fi

geometry="${CUA_RESOLUTION:-1280x800}"
if [[ ! "$geometry" =~ ^([1-9][0-9]*)x([1-9][0-9]*)$ ]]; then
    echo "CUA_RESOLUTION must be WxH" >&2
    exit 1
fi
width="${BASH_REMATCH[1]}"
height="${BASH_REMATCH[2]}"
modeline=$(cvt "$width" "$height" | sed -n 's/^[[:space:]]*Modeline /Modeline /p')
read -r _ mode _ <<<"$modeline"
if [[ -z "$mode" ]]; then
    echo "cvt produced no modeline for $geometry" >&2
    exit 1
fi

# Xorg needs four bytes per pixel at depth 24. The default leaves room for
# RandR modes up to a 4096-square framebuffer, or the requested mode if larger.
default_vram_kib=$((4096 * 4096 * 4 / 1024))
mode_vram_kib=$(((width * height * 4 + 1023) / 1024))
video_ram="${CUA_XORG_VIDEORAM_KIB:-$((mode_vram_kib > default_vram_kib ? mode_vram_kib : default_vram_kib))}"
if [[ ! "$video_ram" =~ ^[1-9][0-9]*$ ]]; then
    echo "CUA_XORG_VIDEORAM_KIB must be a positive integer" >&2
    exit 1
fi

config="${1:?a root-owned Xorg configuration path is required}"
umask 022
cat > "$config" <<EOF
Section "ServerFlags"
    Option "AutoAddDevices" "true"
    Option "AutoAddGPU" "false"
    Option "DontVTSwitch" "true"
    Option "DontZap" "true"
EndSection

Section "InputClass"
    Identifier "Space input devices"
    MatchDevicePath "/dev/input/event*"
    Driver "libinput"
EndSection

Section "Device"
    Identifier "Space framebuffer"
    Driver "dummy"
    VideoRam $video_ram
EndSection

Section "Monitor"
    Identifier "Space monitor"
    HorizSync 5-1000
    VertRefresh 5-200
    $modeline
EndSection

Section "Screen"
    Identifier "Space display"
    Device "Space framebuffer"
    Monitor "Space monitor"
    DefaultDepth 24
    SubSection "Display"
        Depth 24
        Modes $mode
    EndSubSection
EndSection
EOF
