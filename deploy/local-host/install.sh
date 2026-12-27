#!/bin/sh
# Let you run the read-only collector on the machine that runs the harness, without a
# password prompt each time. Run from your own account, after reading collectors/linux.sh:
#
#   sudo sh deploy/local-host/install.sh
#
# Changes: one root-owned copy of the collector, and one sudoers rule that lets you (only you)
# run it as root with no arguments.
# Undo: sudo rm /etc/sudoers.d/zz-audit-collect /usr/local/sbin/audit-collect
# Without this, collect.py asks for your password and runs the repo copy with sudo.
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
user=${SUDO_USER:?run this with sudo from your own account, not as root}
repo=$(cd "$(dirname "$0")/../.." && pwd)
rule=$(mktemp)
trap 'rm -f "$rule"' EXIT
# "" forbids any arguments. The last matching rule wins, hence the zz- file name.
echo "$user ALL=(root) NOPASSWD: /usr/local/sbin/audit-collect \"\"" > "$rule"
visudo -cf "$rule"
install -d -o root -g root -m 0755 /usr/local/sbin
install -o root -g root -m 0755 "$repo/collectors/linux.sh" /usr/local/sbin/audit-collect
install -o root -g root -m 0440 "$rule" /etc/sudoers.d/zz-audit-collect
visudo -c
sha256sum /usr/local/sbin/audit-collect "$repo/collectors/linux.sh"
echo "done"
