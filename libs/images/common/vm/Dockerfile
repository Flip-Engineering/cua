# syntax=docker/dockerfile:1.7
# Turn any Ubuntu 24.04 rootfs image from libs/images into a bootable VM root.
#
# The container variant is the single source of truth for what is installed;
# this layer only adds what a VM needs and a container must not have: a
# kernel + initramfs, systemd as init, udev, cloud-init, netplan (with
# KubeVirt's static DHCP match), sshd, and qemu-guest-agent. The bootloader is
# NOT installed here: make-disk.sh writes GRUB straight into the disk image,
# so this rootfs never runs grub-probe against a device that doesn't exist.
#
# Each base image lists the systemd units that replace its supervisord
# programs in /etc/cua-image/vm-units (one per line); they are enabled here.
#
#   docker buildx build -f common/vm/Dockerfile --build-arg BASE_IMAGE=<rootfs ref> ...
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
USER root
ENV DEBIAN_FRONTEND=noninteractive

# Same retry as the rootfs: under qemu-user (foreign arch) python postinsts
# (cloud-init) intermittently segfault; re-running the configure step passes.
RUN dpkg-query -W -f '${Package}\n' | sort >/tmp/rootfs-packages \
 && apt-get update \
 && for attempt in 1 2 3; do apt-get install -y --no-install-recommends \
      linux-image-virtual initramfs-tools \
      systemd systemd-sysv systemd-resolved systemd-timesyncd udev dbus kmod \
      netplan.io cloud-init cloud-guest-utils openssh-server qemu-guest-agent \
      iproute2 nftables iputils-ping e2fsprogs sudo ca-certificates \
      && break; echo "apt attempt $attempt failed; reconfiguring" >&2; dpkg --configure -a || true; \
      [ "$attempt" = 3 ] && exit 1; done \
 && kernel="$(ls -1 /boot/vmlinuz-* | sort -V | tail -1)" \
 && if [ -x /opt/cua/bin/prepare-xorg.sh ]; then \
      release="${kernel#/boot/vmlinuz-}"; \
      if ! modinfo -k "$release" uinput >/dev/null 2>&1; then \
        apt-get install -y --no-install-recommends "linux-modules-extra-$release"; \
      fi; \
      modinfo -k "$release" uinput >/dev/null; \
      apt-get install -y --no-install-recommends \
        ffmpeg sqlite3 mesa-utils vulkan-tools mesa-vulkan-drivers libvulkan1 \
        libssl-dev git build-essential cmake python3-venv nodejs npm \
        fonts-noto-color-emoji fonts-unifont libfontconfig1 libfreetype6 xfonts-cyrillic \
        xfonts-scalable fonts-liberation fonts-ipafont-gothic fonts-wqy-zenhei \
        fonts-tlwg-loma-otf fonts-freefont-ttf libasound2t64 libatk-bridge2.0-0t64 \
        libatk1.0-0t64 libatspi2.0-0t64 libcairo2 libcups2t64 libdbus-1-3 libdrm2 libgbm1 \
        libglib2.0-0t64 libnspr4 libnss3 libpango-1.0-0 libx11-6 libxcb1 libxcomposite1 \
        libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2 || exit 1; \
    fi \
 && rm -rf /var/lib/apt/lists/* \
 && ln -sf "$(basename "$kernel")" /boot/vmlinuz \
 && ln -sf "initrd.img-${kernel#/boot/vmlinuz-}" /boot/initrd.img \
 && test -s "/boot/initrd.img-${kernel#/boot/vmlinuz-}" \
 && mkdir -p /etc/cua-image \
 && dpkg-query -W -f '${Package}\n' | sort | comm -13 /tmp/rootfs-packages - >/etc/cua-image/variant-packages \
 && rm -f /tmp/rootfs-packages

# CUA-1948: the compromised eMudhra intermediates. Ubuntu's ca-certificates >= 20260816ubuntu0.<release>.1 drops the
# roots they chain to; Debian has not shipped that yet, so disable both roots explicitly (a no-op once they are gone).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && sed -i -E 's#^(mozilla/(emSign_ECC_Root_CA_-_G3|Comodo_AAA_Services_root)\.crt)$#!\1#' /etc/ca-certificates.conf \
 && update-ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# /etc/cua-image/variant-packages: what the VM layer added on top of the
# rootfs. The doctor's fidelity package hash leaves them out, so the two
# variants of one image compare equal unless shared packages differ.

COPY common/vm/files/99-kubevirt.yaml /etc/netplan/99-kubevirt.yaml
COPY common/vm/files/fstab /etc/fstab
COPY common/vm/files/99-cua-cloud.cfg /etc/cloud/cloud.cfg.d/99-cua-cloud.cfg

# CVE-2026-98432 interim guard (IPv4 options dropped before TCP). Remove once
# linux-image-virtual is at or above the fixed version for noble; see
# docs/content/docs/spaces/guides/ip-options-guard.mdx.
COPY common/vm/files/work-input/ /opt/cua/work-input/

# Use Xorg and private uinput only in Linux rootfs images with the guest
# desktop components. The container tier keeps its Xvfb display.
RUN set -e; if [ -x /opt/cua/bin/prepare-xorg.sh ]; then \
      install -m 0644 /opt/cua/work-input/72-cua-uinput.rules /usr/lib/udev/rules.d/; \
      install -m 0644 /opt/cua/work-input/99-cua-work-input.conf /etc/sysctl.d/; \
      install -d /etc/systemd/system/cua-spacesd.service.d; \
      install -m 0644 /opt/cua/work-input/cua-spacesd.conf /etc/systemd/system/cua-spacesd.service.d/work-input.conf; \
      install -m 0644 /opt/cua/work-input/cua-work-memory.service /usr/lib/systemd/system/; \
      install -m 0644 /opt/cua/work-input/73-cua-virtio-render.rules /usr/lib/udev/rules.d/; \
      getent group render >/dev/null || groupadd --system render; \
      usermod -aG render cua; \
      /opt/cua/work-input/harden-desktop.sh; \
      printf '[Unit]\nBindsTo=cua-xorg.service\nAfter=cua-xorg.service\n[Service]\nEnvironment=CUA_X_SERVER=xorg\n' \
        >/etc/systemd/system/cua-desktop.service.d/x-server.conf; \
    fi

COPY common/vm/files/cua-ipopts/cua-ipopts-guard /opt/cua/bin/cua-ipopts-guard
COPY common/vm/files/cua-ipopts/cua-ipopts.nft /etc/cua-image/cua-ipopts.nft
COPY common/vm/files/cua-ipopts/cua-ipopts.service /etc/systemd/system/cua-ipopts.service
COPY common/vm/files/cua-ipopts/90-cua-ipopts.conf /etc/sysctl.d/90-cua-ipopts.conf

RUN chmod 600 /etc/netplan/99-kubevirt.yaml \
 && rm -f /etc/netplan/50-cloud-init.yaml /etc/ssh/ssh_host_* /var/lib/dbus/machine-id
# (machine-id, hostname, resolv.conf and /.dockerenv are build-time bind mounts;
# make-disk.sh fixes them up in the exported tree.)

# systemd owns the VM: enable the base services plus the image's own units, and
# keep supervisord (the container PID 1) from also starting them.
RUN chmod 0755 /opt/cua/bin/cua-ipopts-guard \
 && systemctl enable systemd-networkd systemd-resolved ssh.socket qemu-guest-agent cua-ipopts.service \
 && if systemctl list-unit-files supervisor.service >/dev/null 2>&1; then systemctl mask supervisor.service; fi \
 && if [ -f /etc/cua-image/vm-units ]; then \
      grep -v '^[[:space:]]*\(#\|$\)' /etc/cua-image/vm-units | xargs -r systemctl enable; \
    fi \
 && systemctl set-default multi-user.target

# Marker read by make-disk.sh and by the image's own scripts; images with a
# /etc/cua-image/manifest.json get its variant fields (containerdisk,
# systemd, the VM units) rewritten for the doctor.
RUN mkdir -p /etc/cua-image && echo vm >/etc/cua-image/variant \
 && if [ -x /opt/cua/bin/cua-image-manifest ] && [ -f /etc/cua-image/manifest.json ]; then \
      /opt/cua/bin/cua-image-manifest set-variant --in /etc/cua-image/manifest.json \
        --image-json /etc/cua-image/image.json --variant containerdisk; \
    fi
