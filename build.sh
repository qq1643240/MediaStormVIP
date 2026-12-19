#!/usr/bin/env bash
# 本地构建脚本（Linux / macOS，或 WSL）。
# 遵循 roothide 官方构建指引：https://github.com/roothide/Developer
set -e
export CI=1
if [ -z "$THEOS" ]; then
  bash -c "$(curl -fsSL https://raw.githubusercontent.com/roothide/theos/master/bin/install-theos)"
  export THEOS="$HOME/theos"
  export PATH="$THEOS/bin:$PATH"
fi
make package THEOS_PACKAGE_SCHEME=roothide FINALPACKAGE=1 "$@"
ls -la packages/
