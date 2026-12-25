#!/bin/sh
# Remove the CMCC "wifiaudit" (Hy-Audit) plugin from a ZTE UNP720Z ONT and stop it from coming back.
# Run as root on the ONT (e.g. over the management Telnet).
# Keeps Telnet and all other services untouched. Back up first:
#   tar -cf /var/tmp/wifiaudit.bak.tar -C /usr/local/osgi/local/osgi wifiaudit wifiaudit_bak
set -u
B=/usr/local/osgi/local/osgi/wifiaudit
K=/usr/local/osgi/local/osgi/wifiaudit_bak

for p in plugin_ctl appmonitor l7-audit; do killall "$p" 2>/dev/null; done
sleep 1
for p in plugin_ctl appmonitor l7-audit; do killall -9 "$p" 2>/dev/null; done
sleep 1

# Replace executables and configs with mode-000 directories so that
# `cp -rf wifiaudit_bak/bz/plugin_ctl wifiaudit/bz/plugin_ctl` (done by cspd)
# cannot restore them.
for f in \
  $B/bz/plugin_ctl $B/bz/appmonitor $B/bz/l7-audit \
  $B/bz/plugin_ctl.conf $B/bz/appmonitor.conf $B/bz/outerReporter.conf $B/bz/plugin_center $B/bz/upgrade.conf \
  $B/fh/bin/fhcontrol $B/fh/bin/fhwifiauth $B/fh/bin/pacinspection $B/fh/bin/fhstart.sh \
  $K/bz/plugin_ctl $K/bz/appmonitor $K/bz/l7-audit \
  $K/bz/plugin_ctl.conf $K/bz/appmonitor.conf $K/bz/outerReporter.conf \
  $K/fh/bin/fhcontrol $K/fh/bin/fhwifiauth $K/fh/bin/pacinspection $K/fh/bin/fhstart.sh ; do
  rm -f "$f" 2>/dev/null
  mkdir -p "$f" 2>/dev/null
  chmod 000 "$f" 2>/dev/null
done

rm -f /var/tmp/audit/l7pattern.log /var/tmp/log_appmonitor /var/tmp/plugin_ctl_log /var/tmp/capture.log

echo "remaining processes:"
ps | grep -e plugin_ctl -e appmonitor -e l7-audit | grep -v grep
