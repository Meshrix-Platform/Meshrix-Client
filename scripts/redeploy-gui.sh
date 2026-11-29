#!/usr/bin/env bash
# Build the entry-gui debug binary, refresh AppIcon.icns, install into /Applications, relaunch.
# Idempotent: safe to run after every GUI change. Preserves Contents/Info.plist untouched.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
APP="/Applications/Meshrix Entry.app"
BIN="$ROOT/target/debug/meshrix-entry-gui"
APP_BINARY="$APP/Contents/MacOS/meshrix-entry-gui"
APP_RESOURCES="$APP/Contents/Resources"

stop_binary() {
  pkill -TERM -f -x "$1" 2>/dev/null || {
    status=$?
    if [[ "$status" -ne 1 ]]; then return "$status"; fi
  }
  while pgrep -f -x "$1" >/dev/null; do
    sleep 0.1
  done
}

build_icns() {
  local out_icns="$1"
  local out_dir
  local marker
  marker="$(find "$ROOT/target/debug/build" -name app_icon_1024.png -print0 2>/dev/null | xargs -0 ls -t 2>/dev/null | head -n 1 || true)"
  if [[ -z "$marker" ]]; then
    return 0
  fi
  out_dir="$(dirname "$marker")"
  local tmp_root
  tmp_root="$(mktemp -d "${TMPDIR:-/tmp}/meshrix-iconset.XXXXXX")"
  local iconset="$tmp_root/AppIcon.iconset"
  mkdir -p "$iconset"
  cp "$out_dir/app_icon_16.png"   "$iconset/icon_16x16.png"
  cp "$out_dir/app_icon_32.png"   "$iconset/icon_16x16@2x.png"
  cp "$out_dir/app_icon_32.png"   "$iconset/icon_32x32.png"
  cp "$out_dir/app_icon_64.png"   "$iconset/icon_32x32@2x.png"
  cp "$out_dir/app_icon_128.png"  "$iconset/icon_128x128.png"
  cp "$out_dir/app_icon_256.png"  "$iconset/icon_128x128@2x.png"
  cp "$out_dir/app_icon_256.png"  "$iconset/icon_256x256.png"
  cp "$out_dir/app_icon_512.png"  "$iconset/icon_256x256@2x.png"
  cp "$out_dir/app_icon_512.png"  "$iconset/icon_512x512.png"
  cp "$out_dir/app_icon_1024.png" "$iconset/icon_512x512@2x.png"
  iconutil -c icns "$iconset" -o "$out_icns"
  rm -rf "$tmp_root"
}

cargo build --manifest-path "$ROOT/Cargo.toml" -p meshrix-entry-gui
stop_binary "$APP_BINARY"
stop_binary "$BIN"
mkdir -p "$APP/Contents/MacOS" "$APP_RESOURCES"
cp "$BIN" "$APP_BINARY"
build_icns "$APP_RESOURCES/AppIcon.icns"
touch "$APP"
codesign --force --sign - "$APP"
codesign --verify --deep --strict "$APP"
open "$APP"
echo "redeployed: $APP"
