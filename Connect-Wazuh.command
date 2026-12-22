#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
mkdir -p .local
read -r -p 'Wazuh manager IPv4 [10.77.50.10]: ' host
host=${host:-10.77.50.10}
read -r -p 'Ubuntu SSH administrator [lab]: ' account
account=${account:-lab}
[[ "$account" =~ ^[a-z_][a-z0-9_-]*$ ]] || exit 1
python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$host"
if [ ! -e .local/reader_key ];then
 ssh-keygen -q -t ed25519 -N '' -C SecByte-V5 -f .local/reader_key
fi
echo "Installs one restricted read-only SSH account on $host. Confirm its host fingerprint before proceeding."
remote="$account@$host"
ssh "$remote" 'umask 077; mkdir -p secbyte-install'
scp bridge/reader.py bridge/install.sh .local/reader_key.pub "$remote:secbyte-install/"
ssh -t "$remote" 'sudo bash secbyte-install/install.sh'
printf '{}\n' | ssh -F /dev/null -oBatchMode=yes -oIdentitiesOnly=yes -oStrictHostKeyChecking=yes -i .local/reader_key -T "secbyte-feed@$host" | python3 -c 'import json,sys; assert "cursor" in json.loads(sys.stdin.readline())'
printf '{"host":"%s"}\n' "$host" >.local/stream.tmp
mv .local/stream.tmp .local/stream.json
echo 'Connection verified. Start or restart Start.command and choose Live > Live feed.'
