#!/bin/sh
# Build the local static SDK used by the helper and integration fixtures.
set -eu
export MACOSX_DEPLOYMENT_TARGET=12.0
: "${WORKBENCH_OPENSSL_SOURCE:?Absolute OpenSSL source directory required}"
: "${WORKBENCH_OPENSSL_PREFIX:?Absolute OpenSSL SDK output directory required}"
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
task_build="$task_root/build/macos-$MACOSX_DEPLOYMENT_TARGET-$(basename "$WORKBENCH_OPENSSL_SOURCE")"
mkdir -p "$task_build" "$WORKBENCH_OPENSSL_PREFIX"
cd "$task_build"
perl "$WORKBENCH_OPENSSL_SOURCE/Configure" darwin64-arm64-cc no-shared no-module no-tests no-docs \
  --prefix="$WORKBENCH_OPENSSL_PREFIX" --openssldir="$WORKBENCH_OPENSSL_PREFIX/ssl" --libdir=lib
make -j"${WORKBENCH_BUILD_JOBS:-8}" install_dev
cp "$WORKBENCH_OPENSSL_SOURCE/LICENSE.txt" "$WORKBENCH_OPENSSL_PREFIX/LICENSE.txt"
