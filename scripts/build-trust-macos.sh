#!/bin/sh
set -eu
export MACOSX_DEPLOYMENT_TARGET=12.0
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$task_root/build"
clang -std=c11 -O2 -Wall -Wextra -Werror \
  "$task_root/native/macos-trust/main.c" \
  -framework Security -framework CoreFoundation \
  -o "$task_root/build/macos-trust"
