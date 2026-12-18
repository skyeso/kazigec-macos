#!/bin/zsh
set -euo pipefail

cd "$(dirname "$0")"
ARCH="$(uname -m)"
APP_DIR="build/Kazıgeç.app"

rm -rf build
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp Info.plist "$APP_DIR/Contents/Info.plist"
cp AppIcon.icns "$APP_DIR/Contents/Resources/AppIcon.icns"
printf "APPL????" > "$APP_DIR/Contents/PkgInfo"

swiftc -module-cache-path "$PWD/cache" -O \
    -target "${ARCH}-apple-macos12.0" \
    -framework Cocoa \
    -framework UniformTypeIdentifiers \
    Sources/main.swift Sources/Background.swift Sources/AdditionalResidues.swift Sources/Verification.swift Sources/LoginInventory.swift Sources/Integrations.swift \
    -o "$APP_DIR/Contents/MacOS/Kazigec"

codesign --force --deep --sign - "$APP_DIR"
echo "Build complete: $APP_DIR"
