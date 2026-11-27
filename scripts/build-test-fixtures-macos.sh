#!/bin/sh
set -eu
export MACOSX_DEPLOYMENT_TARGET=12.0
: "${WORKBENCH_OPENSSL_PREFIX:?Set the build SDK directory for OpenSSL}"
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$task_root/build"
clang -std=c11 -O2 -Wall -Wextra -Werror \
  -I"$WORKBENCH_OPENSSL_PREFIX/include" \
  "$task_root/tests/native/pfx-fixture.c" \
  "$WORKBENCH_OPENSSL_PREFIX/lib/libssl.a" \
  "$WORKBENCH_OPENSSL_PREFIX/lib/libcrypto.a" \
  -framework Security -framework CoreFoundation -lpthread \
  -o "$task_root/build/pfx-fixture"
