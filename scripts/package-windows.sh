#!/bin/sh
# Frontend and helper must already be built. Does not install into the OS.
set -eu
: "${WORKBENCH_WINDOWS_TOOLCHAIN:?Absolute LLVM-MinGW directory required}"
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
task_out="$task_root/build/windows/Certificate Workbench"
mkdir -p "$task_out/licenses"
test -f "$task_root/frontend/dist/index.html"
test -f "$task_root/build/windows/openssl-helper.exe"
cd "$task_root/native/windows"
"$WORKBENCH_WINDOWS_TOOLCHAIN/bin/x86_64-w64-mingw32-windres" -i app.rc -o "$task_root/resource_windows_amd64.syso" -O coff
cd "$task_root"
trap 'rm -f "$task_root/resource_windows_amd64.syso"' EXIT HUP INT TERM
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local
# Missing WebView2 reports a requirement; no automatic installer/download.
go build -tags desktop,production,wv2runtime.error -trimpath -ldflags '-s -w -H windowsgui' -o "$task_out/Certificate Workbench.exe" .
go build -trimpath -ldflags '-s -w' -o "$task_out/workbench-check.exe" ./cmd/workbench-check
cp build/windows/openssl-helper.exe build/windows/OpenSSL-LICENSE.txt THIRD-PARTY-NOTICES.txt "$task_out/"
cp LICENSE "$task_out/LICENSE.txt"
task_goroot=$(go env GOROOT)
task_go_license="$task_goroot/LICENSE"
# Homebrew keeps the license next to libexec rather than inside GOROOT.
if [ ! -f "$task_go_license" ]; then task_go_license="$task_goroot/../LICENSE"; fi
cp "$task_go_license" "$task_out/GO-LICENSE.txt"
cp docs/windows-quick-start.txt "$task_out/START-HERE.txt"
cp native/windows/check-installation.cmd "$task_out/Check installation.cmd"
cp "$WORKBENCH_WINDOWS_TOOLCHAIN/LICENSE.TXT" "$task_out/licenses/LLVM-LICENSE.txt"
cp "$WORKBENCH_WINDOWS_TOOLCHAIN/x86_64-w64-mingw32/share/mingw32/"COPYING* "$task_out/licenses/"
printf '%s\n' "$task_out"
