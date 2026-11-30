#!/bin/sh
set -eu

: "${LAB_SSH_PASSWORD:?LAB_SSH_PASSWORD must be set}"
printf 'lab:%s\n' "$LAB_SSH_PASSWORD" | chpasswd
ssh-keygen -A
rsyslogd
/var/ossec/bin/wazuh-control start
exec /usr/sbin/sshd -D
