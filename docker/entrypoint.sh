#!/bin/sh
# Start ClamAV if we are root, then run File Doctor as the filedoctor user.
# The scan itself never uploads file contents.
set -eu
if [ "$(id -u)" = 0 ]; then
  if [ ! -s /var/lib/clamav/main.cvd ] && [ ! -s /var/lib/clamav/main.cld ]; then
    freshclam || true
  fi
  mkdir -p /var/run/clamav /var/log/clamav
  chown clamav:clamav /var/run/clamav /var/log/clamav 2>/dev/null || true
  if [ ! -S /var/run/clamav/clamd.ctl ]; then
    clamd || true
    i=0
    while [ ! -S /var/run/clamav/clamd.ctl ] && [ "$i" -lt 50 ]; do
      i=$((i + 1))
      sleep 0.2
    done
  fi
  exec runuser -u filedoctor -- python3 -m filedoctor "$@"
fi
exec python3 -m filedoctor "$@"
