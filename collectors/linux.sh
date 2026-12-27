#!/bin/sh
# audit-collect: read-only evidence collector for one Linux host.
#
# Installed root-owned at /usr/local/sbin/audit-collect and run as root, but ONLY via
# sudo from a forced-command SSH key. It takes no arguments (sudoers refuses any).
# It writes nothing outside its own temporary directory: every command below only reads.
# Output: a tar stream on stdout holding one file per item plus index.tsv, which records
# for each item: name, exit code, start, end (UTC) and the exact command.
#
# Never collected (may hold secrets): journal contents, environment variables,
# docker inspect, container labels or commands, file contents under home directories.

set -u
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C

OUT=$(mktemp -d /tmp/audit-collect.XXXXXX) || exit 1
# Always remove the temporary directory, however we exit.
trap 'rm -rf "$OUT"' EXIT
trap 'exit 1' INT TERM
INDEX="$OUT/index.tsv"
printf 'name\texit\tstart\tend\tcommand\n' > "$INDEX"

# run NAME TIMEOUT_SECONDS COMMAND...
# Runs one read-only command with a time limit; stdout and stderr go to separate files.
run() {
    name=$1; limit=$2; shift 2
    start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    timeout "$limit" "$@" > "$OUT/$name.out" 2> "$OUT/$name.err" < /dev/null
    rc=$?
    end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$rc" "$start" "$end" "$*" >> "$INDEX"
}

# have COMMAND: true when the command exists here (this script runs on Ubuntu and Arch).
have() { command -v "$1" > /dev/null 2>&1; }

# --- identity of this collection -------------------------------------------------------
run collector-sha256   10 sha256sum "$0"
run os-release         10 cat /etc/os-release
run uname              10 uname -a
run uptime             10 uptime
run clock              10 timedatectl show

# --- network exposure ------------------------------------------------------------------
run listening          30 ss -tulpnH
run firewall-nft       30 nft list ruleset
have ufw && run firewall-ufw 30 ufw status verbose
have tailscale && run tailscale-serve 30 tailscale serve status --json

# --- services and scheduled jobs -------------------------------------------------------
run services-running   30 systemctl list-units --type=service --state=running --no-pager --plain --no-legend
run services-enabled   30 systemctl list-unit-files --state=enabled --no-pager --plain --no-legend
run timers             30 systemctl list-timers --all --no-pager --plain --no-legend
run units-failed       30 systemctl list-units --state=failed --no-pager --plain --no-legend

# --- containers (names, images, ports only) --------------------------------------------
if have docker; then
    run docker-ps      30 docker ps --all --no-trunc --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}\t{{.Networks}}'
    run docker-images  30 docker image ls --format '{{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.CreatedSince}}'
fi

# --- pending updates (from the local package lists, which may be stale) ----------------
if have apt; then
    run updates-apt        60 apt list --upgradable
    run updates-apt-stamp  10 stat -c '%y' /var/lib/apt/periodic/update-success-stamp
fi
if have pacman; then
    run updates-pacman     60 pacman -Qu
    run updates-pacman-db  10 stat -c '%n %y' /var/lib/pacman/sync/core.db /var/lib/pacman/sync/extra.db
fi

# --- SSH server and accounts -----------------------------------------------------------
run sshd-effective     30 sshd -T
run accounts           10 sh -c 'getent passwd | cut -d: -f1,3,6,7'
run groups-privileged  10 sh -c 'getent group sudo wheel docker adm lxd || true'
run sudoers            10 sh -c 'grep -hv "^\s*#" /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v "^\s*$"'
# Fingerprints only, never the keys themselves.
run authorized-keys    30 sh -c 'for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys /var/lib/*/.ssh/authorized_keys; do [ -f "$f" ] && { echo "== $f"; ssh-keygen -lf "$f"; }; done; true'

# --- host hardening scan ---------------------------------------------------------------
# Lynis's log and report go into our temporary directory, not /var/log.
if have lynis; then
    run lynis 900 lynis audit system --quick --no-colors \
        --log-file "$OUT/lynis.log" --report-file "$OUT/lynis-report.dat"
fi

# --- ship it ---------------------------------------------------------------------------
tar -C "$OUT" -cf - .
