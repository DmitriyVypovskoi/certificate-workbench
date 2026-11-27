#!/bin/sh
# Package a development build. Run the frontend build first.
set -eu
export MACOSX_DEPLOYMENT_TARGET=12.0
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$task_root"
test -f frontend/dist/index.html || { echo 'Build the frontend first.' >&2; exit 1; }
mkdir -p build
export GOTOOLCHAIN=local
export CGO_CFLAGS="${CGO_CFLAGS:--O2 -g} -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
export CGO_LDFLAGS="${CGO_LDFLAGS:--O2 -g} -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
go build -tags desktop,production -trimpath -o 'build/Certificate Workbench' .
task_app="${WORKBENCH_APP_BUNDLE:-$task_root/build/desktop.noindex/Certificate Workbench.app}"
mkdir -p "$task_app/Contents/MacOS" "$task_app/Contents/Resources"
cp 'build/Certificate Workbench' "$task_app/Contents/MacOS/Certificate Workbench"
cat > "$task_app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleName</key><string>Certificate Workbench</string>
<key>CFBundleDisplayName</key><string>Certificate Workbench</string>
<key>CFBundleExecutable</key><string>Certificate Workbench</string>
<key>CFBundleIdentifier</key><string>local.certificate-workbench.desktop</string>
<key>CFBundleVersion</key><string>0.10.4</string>
<key>CFBundleShortVersionString</key><string>0.10.4</string>
<key>LSMinimumSystemVersion</key><string>12.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSRequiresAquaSystemAppearance</key><false/>
</dict></plist>
PLIST
cp THIRD-PARTY-NOTICES.txt "$task_app/Contents/Resources/THIRD-PARTY-NOTICES.txt"
cp LICENSE "$task_app/Contents/Resources/LICENSE.txt"
task_goroot=$(go env GOROOT)
task_go_license="$task_goroot/LICENSE"
# Homebrew keeps the license next to libexec rather than inside GOROOT.
if [ ! -f "$task_go_license" ]; then task_go_license="$task_goroot/../LICENSE"; fi
cp "$task_go_license" "$task_app/Contents/Resources/GO-LICENSE.txt"
test -f build/openssl-helper || { echo 'Build the OpenSSL helper first.' >&2; exit 1; }
cp build/openssl-helper "$task_app/Contents/MacOS/openssl-helper"
test -f build/macos-trust || { echo 'Build the macOS trust helper first.' >&2; exit 1; }
cp build/macos-trust "$task_app/Contents/MacOS/macos-trust"
cp build/OpenSSL-LICENSE.txt "$task_app/Contents/Resources/OpenSSL-LICENSE.txt"
codesign --force --sign - "$task_app/Contents/MacOS/openssl-helper"
codesign --force --sign - "$task_app/Contents/MacOS/macos-trust"
codesign --force --sign - "$task_app"
codesign --verify --deep --strict "$task_app"
printf '%s\n' "$task_app"
