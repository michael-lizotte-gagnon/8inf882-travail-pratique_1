#!/bin/sh
set -eu
umask 077

: "${HOME:?HOME must be set}"
mkdir -p "$HOME/Documents"
set -C
od -An -N 64 -tx1 /dev/urandom > "$HOME/Documents/out.txt"
