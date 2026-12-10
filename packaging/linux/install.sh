#!/bin/sh
# Installs Burrow from this folder. Run:  sh install.sh
set -e
here=$(dirname "$(readlink -f "$0")")
[ "$(id -u)" -eq 0 ] && { echo "Run without sudo; it asks for your password itself."; exit 1; }
if [ -e /usr/local/bin/burrow ]; then
    sudo /usr/local/bin/burrow down >/dev/null 2>&1 || true   # disconnect an old copy
fi
sudo install -m755 "$here/burrow" /usr/local/bin/burrow
/usr/local/bin/burrow version
echo
echo "Installed. Close any old Burrow window, then run:  burrow gui"
echo "After the first run, Burrow is also in your app menu."
