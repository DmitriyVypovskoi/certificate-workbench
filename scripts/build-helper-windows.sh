#!/bin/sh
# Cross-build the pinned OpenSSL helper for Windows x64 using LLVM-MinGW.
set -eu
: "${WORKBENCH_WINDOWS_TOOLCHAIN:?Absolute LLVM-MinGW directory required}"
: "${WORKBENCH_OPENSSL_SOURCE:?Absolute OpenSSL source directory required}"
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
task_openssl_version=$(basename "$WORKBENCH_OPENSSL_SOURCE")
task_build="$task_root/build/windows-$task_openssl_version"
mkdir -p "$task_build" "$task_root/build/windows"
task_cc="$WORKBENCH_WINDOWS_TOOLCHAIN/bin/x86_64-w64-mingw32-clang"
test -x "$task_cc"
cd "$task_build"
if [ ! -f Makefile ]; then
  perl "$WORKBENCH_OPENSSL_SOURCE/Configure" mingw64 no-shared no-module no-tests no-docs no-asm \
    --cross-compile-prefix="$WORKBENCH_WINDOWS_TOOLCHAIN/bin/x86_64-w64-mingw32-" \
    --prefix=C:/CertificateWorkbench/OpenSSL --openssldir=C:/CertificateWorkbench/OpenSSL/config
fi
make -j"${WORKBENCH_BUILD_JOBS:-8}" build_libs
"$task_cc" -std=c11 -O2 -Wall -Wextra -Werror -static \
  -I"$task_build/include" -I"$WORKBENCH_OPENSSL_SOURCE/include" \
  "$task_root/native/openssl-helper/main.c" "$task_root/native/openssl-helper/verify.c" "$task_root/native/openssl-helper/container.c" \
  "$task_build/libssl.a" "$task_build/libcrypto.a" -lws2_32 -lgdi32 -ladvapi32 -lcrypt32 -lbcrypt \
  -o "$task_root/build/windows/openssl-helper.exe"
cp "$WORKBENCH_OPENSSL_SOURCE/LICENSE.txt" "$task_root/build/windows/OpenSSL-LICENSE.txt"
