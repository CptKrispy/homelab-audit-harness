#!/bin/sh
# Undo install.sh. Run: sudo sh deploy/remote-host/uninstall.sh
# Leaves lynis installed; remove it with your package manager if you like.
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
rm -f /etc/sudoers.d/zz-audit-collect /usr/local/sbin/audit-collect
rm -rf /var/lib/auditor
getent passwd auditor > /dev/null && userdel auditor
visudo -c
echo "auditor access removed"
