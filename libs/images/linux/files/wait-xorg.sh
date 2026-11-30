#!/usr/bin/env bash
set -euo pipefail

# systemd bounds startup via TimeoutStartSec. The display is ready when the
# desktop user can connect, even if the socket already existed at startup.
until xdpyinfo -display "${CUA_DISPLAY:-:1}" >/dev/null 2>&1; do
    sleep 0.1
done
