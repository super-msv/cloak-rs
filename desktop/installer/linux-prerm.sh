#!/bin/sh
# Before the app is removed (not upgraded): the system VPN it started, if
# any, is stopped and its kill switch lifted, so removing cloak never leaves
# the computer without internet. A cloak-vpn service (set up with the
# `cloak` command-line tool) is left alone: it's that tool's.
case "$1" in
  remove | purge | 0) ;;
  *) exit 0 ;;
esac
if [ ! -e /etc/systemd/system/cloak-vpn.service ] && [ -x /usr/bin/cloak-desktop ]; then
  /usr/bin/cloak-desktop vpn down || true
fi
exit 0
