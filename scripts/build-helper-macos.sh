#!/bin/sh
set -eu
export MACOSX_DEPLOYMENT_TARGET=12.0
# Explicit build-time SDK path, never discovered from a user's project/PATH.
: "${WORKBENCH_OPENSSL_PREFIX:?Set the build SDK directory for OpenSSL}"
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$task_root/build"
clang -std=c11 -O2 -Wall -Wextra -Werror \
  -I"$WORKBENCH_OPENSSL_PREFIX/include" \
  "$task_root/native/openssl-helper/main.c" \
  "$task_root/native/openssl-helper/verify.c" \
  "$task_root/native/openssl-helper/container.c" \
  "$WORKBENCH_OPENSSL_PREFIX/lib/libssl.a" \
  "$WORKBENCH_OPENSSL_PREFIX/lib/libcrypto.a" \
  -framework Security -framework CoreFoundation -lpthread \
  -o "$task_root/build/openssl-helper"
cp "$WORKBENCH_OPENSSL_PREFIX/LICENSE.txt" "$task_root/build/OpenSSL-LICENSE.txt"
