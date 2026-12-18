#!/bin/sh
# Screenshots of the interface with the stand-in backend, for reviewing the
# design: ./shoot.sh OUTDIR [SCENE...] (scenes are in scene.js).
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?an output folder}; shift
mkdir -p "$out"
[ $# -gt 0 ] || set -- home chat react group empty code progress sent pair offer offer-share offer-device live new-group group-info contact share seal settings devices new drop tray vpn-options leaks no-fs lightbox long long-react empty-rail search-none join-fail scrolled toasts fleeting timer backup restore
profile=$(mktemp -d)
for scene in "$@"; do
  google-chrome-stable --headless=new --disable-gpu --no-first-run --no-default-browser-check \
    --disable-background-networking --disable-component-update --disable-sync \
    --disable-features=MediaRouter,OptimizationHints,Translate --user-data-dir="$profile" \
    --allow-file-access-from-files --hide-scrollbars --window-size=${SIZE:-1180,780} \
    --virtual-time-budget=4000 --screenshot="$out/$scene.png" \
    "file://$here/index.html?still#$scene" >/dev/null 2>&1
done
rm -rf "$profile"
ls "$out"
