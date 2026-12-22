#!/bin/sh
# Cua sends the same resolv.conf it would bind on a new Space over stdin.
# A write under runsc is local to this boot. Persist the data beside the
# desktop image's startup hooks, where it survives a Docker stop/start.
set -eu
conf=$(cat)
[ -n "$conf" ]
file=/etc/resolv.conf
hooks=/opt/cua/entrypoint.d
hook="$hooks/20-cua-resolver.sh"
saved="$hooks/20-cua-resolver.conf"

# Keep the current desktop usable even when it has no writable hook directory.
printf '%s\n' "$conf" > "$file"
[ -d "$hooks" ] || exit 0

# The launcher sources *.sh. Only install a finished script, and keep the
# resolver data separate so the launcher never interprets it as shell code.
tmp=$(mktemp "$hooks/.resolver.XXXXXX")
trap 'rm -f "$tmp"' EXIT
printf '%s\n' "$conf" > "$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" "$saved"

tmp=$(mktemp "$hooks/.resolver.XXXXXX")
cat > "$tmp" <<'CUA_START'
# Cua desktop on gVisor. Docker's bridge resolver is outside this network stack.
if [ -s /opt/cua/entrypoint.d/20-cua-resolver.conf ] &&
   [ "$(awk '$1 == "nameserver" {print $2}' /etc/resolv.conf)" = 127.0.0.11 ]; then
    cat /opt/cua/entrypoint.d/20-cua-resolver.conf > /etc/resolv.conf ||
        printf '%s\n' "Cua could not restore the guest resolver" >&2
fi
CUA_START
chmod 0644 "$tmp"
mv -f "$tmp" "$hook"
