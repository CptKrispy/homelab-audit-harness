#!/bin/sh
# Give the audit harness read-only access to this Linux host. Run as root from a clone of
# this repo, after reading this file and collectors/linux.sh:
#
#   sudo sh deploy/remote-host/install.sh auditor_ed25519.pub 192.0.2.50
#
# Arguments: the harness's SSH public key, and the one address (or CIDR) it connects from.
# Changes: a system user "auditor" with no password; lynis; one root-owned collector script;
# one sudoers rule allowing that script with no arguments; one forced-command SSH key.
# Undo: sudo sh deploy/remote-host/uninstall.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
[ $# -eq 2 ] || { echo "usage: sudo sh install.sh PUBLIC_KEY_FILE FROM_ADDRESS"; exit 1; }
repo=$(cd "$(dirname "$0")/../.." && pwd)
key_file=$1
from=$2

echo "== 1. check the inputs"
# Exactly one key, and nothing but the key: its restrictions are added below, so a key file
# that carried its own options could not loosen them.
[ "$(grep -c . "$key_file")" = 1 ] || { echo "$key_file must hold exactly one public key"; exit 1; }
ssh-keygen -lf "$key_file" > /dev/null
read -r type blob _ < "$key_file"
case "$type" in
    ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) ;;
    *) echo "unsupported or optioned key line (starts with $type)"; exit 1 ;;
esac
case "$from" in
    ""|*[!0-9A-Fa-f.:/]*) echo "FROM_ADDRESS must be one IP address or CIDR"; exit 1 ;;
esac

echo "== 2. sshd settings that could block or loosen the auditor login"
sshd -T | grep -iE '^(allowusers|allowgroups|denyusers|denygroups|pubkeyauthentication|authorizedkeysfile) ' || true

echo "== 3. the sudoers rule"
rule=$(mktemp)
trap 'rm -f "$rule"' EXIT
# "" forbids any arguments. The last matching rule wins, hence the zz- file name.
echo 'auditor ALL=(root) NOPASSWD: /usr/local/sbin/audit-collect ""' > "$rule"
visudo -cf "$rule"

echo "== 4. lynis"
if command -v apt-get > /dev/null; then apt-get install -y lynis
elif command -v pacman > /dev/null; then pacman -S --needed --noconfirm lynis
elif command -v dnf > /dev/null; then dnf install -y lynis
else echo "install lynis yourself: the collector skips it when missing"; fi

echo "== 5. auditor user (no password; home owned by root, so it cannot change its own key)"
getent passwd auditor > /dev/null ||
    useradd --system --home-dir /var/lib/auditor --no-create-home --shell /bin/sh auditor
usermod -p '*' auditor
install -d -o root -g root -m 0755 /var/lib/auditor /var/lib/auditor/.ssh
line="restrict,from=\"$from\",command=\"sudo -n /usr/local/sbin/audit-collect\" $type $blob auditor@homelab-audit"
printf '%s\n' "$line" > /var/lib/auditor/.ssh/authorized_keys
chown root:root /var/lib/auditor/.ssh/authorized_keys
chmod 0644 /var/lib/auditor/.ssh/authorized_keys

echo "== 6. collector and sudoers rule"
install -d -o root -g root -m 0755 /usr/local/sbin
install -o root -g root -m 0755 "$repo/collectors/linux.sh" /usr/local/sbin/audit-collect
install -o root -g root -m 0440 "$rule" /etc/sudoers.d/zz-audit-collect
visudo -c

echo "== 7. result: compare this hash with collectors/linux.sh in the repo you reviewed"
sha256sum /usr/local/sbin/audit-collect "$repo/collectors/linux.sh"
sudo -l -U auditor | tail -n 2
echo "done"
