#!/bin/bash
# Hello Privacy 商业发布打包脚本（通用架构 Release + 可选签名/公证 + DMG/ZIP/SHA256）
#
# 用法:
#   bash scripts/package_release.sh                              # 本地无签名验证包（ad-hoc 签名）
#   SIGN_IDENTITY="Developer ID Application: Name (TEAMID)" \
#   TEAM_ID="TEAMID" bash scripts/package_release.sh             # Developer ID 签名
#   SIGN_IDENTITY="..." TEAM_ID="..." NOTARY_PROFILE="hp-notary" \
#     bash scripts/package_release.sh                            # 签名 + Apple 公证 + staple
#
# 环境变量:
#   SIGN_IDENTITY   Developer ID Application 证书名称；为空则 ad-hoc 本地验证包
#   TEAM_ID         Apple Developer Team ID（签名时使用）
#   NOTARY_PROFILE  xcrun notarytool 保存的 keychain profile 名称（公证时使用）
#   ARCHS           默认 "arm64 x86_64"（Apple Silicon + Intel）
#   OUTPUT_DIR      默认 <repo>/dist
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="HelloPrivacy"
SCHEME="HelloPrivacy"
PROJECT="$ROOT/$APP_NAME.xcodeproj"
BUILD_DIR="$ROOT/build/release"
DIST_DIR="${OUTPUT_DIR:-$ROOT/dist}"
ARCHS="${ARCHS:-arm64 x86_64}"
SIGN_IDENTITY="${SIGN_IDENTITY:-}"
TEAM_ID="${TEAM_ID:-}"
NOTARY_PROFILE="${NOTARY_PROFILE:-}"

VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$ROOT/HelloPrivacy/Info.plist")"
BUILD_NUM="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$ROOT/HelloPrivacy/Info.plist")"

if ! command -v xcodebuild >/dev/null 2>&1; then
    echo "错误: 未找到 xcodebuild。" >&2
    exit 1
fi

echo "== Hello Privacy $VERSION ($BUILD_NUM) 发布打包 =="
echo "ARCHS=$ARCHS  SIGN_IDENTITY=${SIGN_IDENTITY:-<ad-hoc>}  NOTARY_PROFILE=${NOTARY_PROFILE:-<skip>}"

rm -rf "$BUILD_DIR"
mkdir -p "$(dirname "$BUILD_DIR")" "$DIST_DIR"

echo "[1/5] 构建 Release..."
BUILD_ARGS=(
    -project "$PROJECT"
    -scheme "$SCHEME"
    -configuration Release
    -derivedDataPath "$BUILD_DIR"
    ARCHS="$ARCHS"
    ONLY_ACTIVE_ARCH=NO
    ENABLE_HARDENED_RUNTIME=YES
)
if [ -n "$SIGN_IDENTITY" ]; then
    BUILD_ARGS+=(
        CODE_SIGN_STYLE=Manual
        CODE_SIGN_IDENTITY="$SIGN_IDENTITY"
        CODE_SIGNING_REQUIRED=YES
        CODE_SIGNING_ALLOWED=YES
    )
    if [ -n "$TEAM_ID" ]; then
        BUILD_ARGS+=(DEVELOPMENT_TEAM="$TEAM_ID")
    fi
else
    BUILD_ARGS+=(
        CODE_SIGN_IDENTITY=""
        CODE_SIGNING_REQUIRED=NO
        CODE_SIGNING_ALLOWED=NO
    )
fi
xcodebuild "${BUILD_ARGS[@]}" build > "$BUILD_DIR.build.log" 2>&1 || {
    echo "构建失败，日志末尾：" >&2
    tail -40 "$BUILD_DIR.build.log" >&2
    exit 1
}
tail -3 "$BUILD_DIR.build.log"

APP_PATH="$BUILD_DIR/Build/Products/Release/$APP_NAME.app"
if [ ! -d "$APP_PATH" ]; then
    echo "错误: 未找到构建产物 $APP_PATH" >&2
    exit 1
fi

echo "[2/5] 签名与校验..."
if [ -n "$SIGN_IDENTITY" ]; then
    # 显式以 hardened runtime + 安全时间戳签名应用（包含 entitlements）
    codesign --force --options runtime --timestamp \
        --sign "$SIGN_IDENTITY" \
        --entitlements "$ROOT/HelloPrivacy/HelloPrivacy.entitlements" \
        "$APP_PATH"
else
    codesign --force --sign - "$APP_PATH" >/dev/null 2>&1 || true
fi
codesign --verify --deep --strict --verbose=2 "$APP_PATH"
lipo -info "$APP_PATH/Contents/MacOS/$APP_NAME"

# 校验版本信息与二进制架构覆盖
PLIST_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP_PATH/Contents/Info.plist")"
if [ "$PLIST_VERSION" != "$VERSION" ]; then
    echo "错误: 应用内版本 $PLIST_VERSION 与源 Info.plist $VERSION 不一致" >&2
    exit 1
fi

echo "[3/5] 生成发布产物到 $DIST_DIR..."
rm -f "$DIST_DIR/$APP_NAME-$VERSION.dmg" "$DIST_DIR/$APP_NAME-$VERSION.zip" "$DIST_DIR/SHA256SUMS.txt"
ditto "$APP_PATH" "$DIST_DIR/$APP_NAME.app"
(cd "$DIST_DIR" && ditto -c -k --sequesterRsrc --keepParent "$APP_NAME.app" "$APP_NAME-$VERSION.zip")

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hello_privacy_dmg.XXXXXX")"
cleanup() {
    if [ -n "${MOUNT_POINT:-}" ] && [ -d "$MOUNT_POINT" ]; then
        hdiutil detach "$MOUNT_POINT" >/dev/null 2>&1 || true
    fi
    rm -rf "$STAGE_DIR"
}
trap cleanup EXIT
cp -R "$APP_PATH" "$STAGE_DIR/$APP_NAME.app"
ln -s /Applications "$STAGE_DIR/Applications"

DMG_PATH="$DIST_DIR/$APP_NAME-$VERSION.dmg"
hdiutil create -volname "Hello Privacy $VERSION" -srcfolder "$STAGE_DIR" -ov -format UDZO -quiet "$DMG_PATH"

if [ -n "$SIGN_IDENTITY" ]; then
    codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG_PATH"
fi

echo "[4/5] 校验发布产物..."
hdiutil verify "$DMG_PATH" >/dev/null
echo "DMG 校验通过: $DMG_PATH"

if [ -n "$NOTARY_PROFILE" ]; then
    if [ -z "$SIGN_IDENTITY" ]; then
        echo "错误: 公证需要 Developer ID 签名 (SIGN_IDENTITY 未设置)" >&2
        exit 1
    fi
    echo "提交 Apple 公证（notarytool profile: $NOTARY_PROFILE）..."
    xcrun notarytool submit "$DMG_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$DMG_PATH"
    xcrun stapler validate "$DMG_PATH"
    echo "公证与装订完成。"
fi

echo "[5/5] 生成校验和..."
(cd "$DIST_DIR" && shasum -a 256 "$APP_NAME-$VERSION.dmg" "$APP_NAME-$VERSION.zip" > SHA256SUMS.txt)

echo ""
echo "== 发布产物 =="
echo "App : $DIST_DIR/$APP_NAME.app"
echo "ZIP : $DIST_DIR/$APP_NAME-$VERSION.zip"
echo "DMG : $DMG_PATH"
echo "SHA : $DIST_DIR/SHA256SUMS.txt"
cat "$DIST_DIR/SHA256SUMS.txt"
