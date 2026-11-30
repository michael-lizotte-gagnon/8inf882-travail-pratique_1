#!/bin/sh
set -eu

: "${LAB_SSH_RED_PASSWORD:?LAB_SSH_RED_PASSWORD must be set}"
printf 'lab:%s\n' "$LAB_SSH_RED_PASSWORD" | chpasswd
ssh-keygen -A
exec /usr/sbin/sshd -D
