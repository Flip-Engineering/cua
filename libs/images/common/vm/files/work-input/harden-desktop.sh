#!/bin/sh
set -eu

test "$(id -u)" = 0
# Keep the package in the image manifest. The file mode override survives
# package upgrades and also covers cloud-init seeds which grant SSH sudo.
dpkg-statoverride --update --add root root 0750 /usr/bin/sudo
rm -f /etc/sudoers.d/90-cua
for group in sudo admin docker; do
    if id -nG cua | tr ' ' '\n' | grep -Fxq "$group"; then
        gpasswd -d cua "$group"
    fi
done
