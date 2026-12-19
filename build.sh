#!/bin/bash
# Hello Privacy 开发构建脚本
# 用法:
#   bash build.sh                 # 通用架构 Release 构建（arm64 + x86_64）
#   ARCHS=arm64 bash build.sh     # 仅当前/指定架构
# 商业发布/签名/公证/打包请使用: bash scripts/package_release.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="HelloPrivacy"
SCHEME="HelloPrivacy"
BUILD_DIR="$ROOT/build/dev"
ARCHS="${ARCHS:-arm64 x86_64}"

if ! command -v xcodebuild >/dev/null 2>&1; then
    echo "错误: 未找到 xcodebuild，请先安装 Xcode。" >&2
    exit 1
fi

echo "[1/3] 清理旧的开发构建产物..."
rm -rf "$BUILD_DIR"

echo "[2/3] 编译 Release（ARCHS=$ARCHS）..."
xcodebuild \
    -project "$ROOT/$APP_NAME.xcodeproj" \
    -scheme "$SCHEME" \
    -configuration Release \
    -derivedDataPath "$BUILD_DIR" \
    CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO CODE_SIGNING_ALLOWED=NO \
    ARCHS="$ARCHS" ONLY_ACTIVE_ARCH=NO \
    build | tail -20

APP_PATH="$BUILD_DIR/Build/Products/Release/$APP_NAME.app"
if [ ! -d "$APP_PATH" ]; then
    echo "编译失败：未找到产物 $APP_PATH" >&2
    exit 1
fi

echo "[3/3] 复制应用到工程目录并进行 ad-hoc 签名（本地运行）..."
codesign --force --sign - "$APP_PATH" >/dev/null 2>&1 || true
rm -rf "$ROOT/$APP_NAME.app"
ditto "$APP_PATH" "$ROOT/$APP_NAME.app"

echo "构建成功: $ROOT/$APP_NAME.app"
lipo -info "$ROOT/$APP_NAME.app/Contents/MacOS/$APP_NAME"
echo "运行: open \"$ROOT/$APP_NAME.app\""
