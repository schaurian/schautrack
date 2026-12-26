#!/bin/sh
# Build schautrack.com's screenshot set (gh-pages: shots/ and og.png) from the
# raw captures. Dark mode only (owner, 2026-12-20).
#
#   scripts/site-shots.sh <gh-pages checkout> <dir with dark-store-*.png>
#
# Inputs: docs/screenshots/*.png from scripts/screenshots.ts (web) and the
# emulator captures from scripts/android-shots.sh. Needs ImageMagick 7 with
# AVIF and WebP. Each picture gets avif + webp + a jpg fallback, at the sizes
# the page's <picture> elements ask for.
set -eu

SITE=${1:?gh-pages checkout}
DROID=${2:?dir with dark-store-*.png}
WEB=docs/screenshots
OUT="$SITE/shots"
mkdir -p "$OUT"

# name source width [crop geometry]
emit() {
  name=$1 src=$2 width=$3 crop=${4:-}
  for ext in avif webp jpg; do
    case $ext in avif) q=62 ;; webp) q=82 ;; jpg) q=86 ;; esac
    # -alpha remove: an alpha channel let the old Android AVIFs render
    # see-through on the page's tinted plates.
    if [ -n "$crop" ]; then
      magick "$src" -crop "$crop" +repage -alpha remove -alpha off -resize "${width}x" -strip -quality $q "$OUT/$name-$width.$ext"
    else
      magick "$src" -alpha remove -alpha off -resize "${width}x" -strip -quality $q "$OUT/$name-$width.$ext"
    fi
  done
  echo "  $OUT/$name-$width.{avif,webp,jpg} $(magick identify -format '%wx%h' "$OUT/$name-$width.jpg")"
}

# The small widths are the phone candidates in each srcset (index.html); a
# width dropped here leaves a stale picture on the site. card-timeline has no
# small one: its AVIF at 600 px came out larger than at 820.
emit hero-desk-dark   "$WEB/dashboard-desktop.png" 640
emit hero-desk-dark   "$WEB/dashboard-desktop.png" 1200
emit hero-desk-dark   "$WEB/dashboard-desktop.png" 2000
emit hero-phone-dark  "$WEB/dashboard-mobile.png"  320
emit hero-phone-dark  "$WEB/dashboard-mobile.png"  480
emit add-dark         "$WEB/add-sheet-mobile.png"  480
emit add-dark         "$WEB/add-sheet-mobile.png"  640
emit macros-dark      "$WEB/card-macros.png"       600
emit macros-dark      "$WEB/card-macros.png"       1100
emit trend-dark       "$WEB/card-trend.png"        600
emit trend-dark       "$WEB/card-trend.png"        1100
emit timeline-dark    "$WEB/card-timeline.png"     820

# The emulator's status bar (top 110 px) and gesture pill are not the app:
# 1080x2400 (Pixel 6 AVD) -> 1080x2220, 1080x2340 (w0's "schautrack" AVD,
# pill from y=2290) -> 1080x2170.
h=$(magick identify -format '%h' "$DROID/dark-store-today.png")
case $h in
  2400) app=1080x2220+0+110 ;;
  2340) app=1080x2170+0+110 ;;
  *) echo "unexpected capture height $h: add its crop to site-shots.sh" >&2; exit 1 ;;
esac
emit android-today-dark "$DROID/dark-store-today.png" 320 $app
emit android-today-dark "$DROID/dark-store-today.png" 540 $app
emit android-add-dark   "$DROID/dark-store-add.png"   320 $app
emit android-add-dark   "$DROID/dark-store-add.png"   540 $app

magick "$WEB/og.png" -alpha remove -alpha off "$SITE/og.png"
echo "  $SITE/og.png"
