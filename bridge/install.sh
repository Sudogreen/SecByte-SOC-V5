#!/bin/bash
# Executed on the Ubuntu Wazuh manager by its administrator.
set -euo pipefail
cd "$(dirname "$0")"
test "$(id -u)" = 0
test -f /var/ossec/etc/ossec.conf
getent group wazuh >/dev/null
ssh-keygen -lf reader_key.pub
grep -Eq '^ssh-ed25519 [a-zA-Z0-9+/=]+( .*)?$' reader_key.pub
test "$(wc -l < reader_key.pub)" -eq 1
home=/var/lib/secbyte-feed
if id secbyte-feed >/dev/null 2>&1;then
  test "$(getent passwd secbyte-feed | cut -d: -f6)" = "$home"
  test -f "$home/.secbyte-installed"
else
  useradd --system --no-create-home --home-dir "$home" --shell /bin/sh --gid wazuh secbyte-feed
  install -d -o root -g root -m 755 "$home"
  touch "$home/.secbyte-installed"
fi
install -d -o root -g root -m 755 "$home/.ssh"
install -o root -g root -m 644 reader.py "$home/reader.py"
umask 022
printf 'restrict,command="/usr/bin/python3 -I -u /var/lib/secbyte-feed/reader.py" %s\n' "$(cat reader_key.pub)" > "$home/.ssh/authorized_keys"
chmod 644 "$home/.ssh/authorized_keys"
if ! runuser -u secbyte-feed -- test -r /var/ossec/logs/archives/archives.json;then
 echo 'Archive not readable yet. Enable logall_json, check the wazuh group and wait for the first event.'
 exit 1
fi
echo 'Restricted archive reader installed.'
