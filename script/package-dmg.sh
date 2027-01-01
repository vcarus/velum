#!/usr/bin/env bash
# Builds and packages a single-architecture macOS 15+ disk image (`Velum-<version>-macos-<arch>.dmg`)
# for either `arm64` (Apple Silicon) or `x86_64` (Intel).

set -euo pipefail

REPO_ROOT="$(cd "$(/usr/bin/dirname "$0")/.." && pwd)"
ARCH="$(/usr/bin/uname -m)"
VERSION=""
OUT_DIR="${REPO_ROOT}/dist"
SIGN_IDENTITY="${VELUM_SIGN_IDENTITY:--}"
SKIP_BUILD=0

usage() {
    cat <<'EOF'
Usage: package-dmg.sh [--arch <arm64|x86_64>] [--version <X.Y.Z>] [--out-dir <DIR>]
                      [--sign-identity <ID>] [--skip-build]

Options:
  --arch <arm64|x86_64>  Target macOS architecture slice (default: host uname -m).
  --version <X.Y.Z>      Bundle and DMG version (default: workspace version from Cargo.toml).
  --out-dir <DIR>        Output directory for the generated DMG (default: ./dist).
  --sign-identity <ID>   codesign identity (default: "-" ad-hoc, or VELUM_SIGN_IDENTITY).
  --skip-build           Reuse existing release artifacts instead of invoking cargo/swift build.
  -h, --help             Show this help text.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)
            ARCH="${2:?missing architecture after --arch}"
            shift 2
            ;;
        --version)
            VERSION="${2:?missing version after --version}"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="${2:?missing directory after --out-dir}"
            shift 2
            ;;
        --sign-identity)
            SIGN_IDENTITY="${2:?missing identity after --sign-identity}"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "${ARCH}" in
    arm64)
        RUST_TARGET="aarch64-apple-darwin"
        SWIFT_TRIPLE="arm64-apple-macosx15.0"
        ;;
    x86_64)
        RUST_TARGET="x86_64-apple-darwin"
        SWIFT_TRIPLE="x86_64-apple-macosx15.0"
        ;;
    *)
        echo "error: unsupported --arch '${ARCH}' (expected 'arm64' or 'x86_64')" >&2
        exit 2
        ;;
esac

if [[ -z "${VERSION}" ]]; then
    VERSION="$(/usr/bin/awk -F'"' '/^version = "/{print $2; exit}' "${REPO_ROOT}/Cargo.toml")"
fi
if [[ -z "${VERSION}" ]]; then
    echo "error: failed to determine Velum version from Cargo.toml" >&2
    exit 1
fi

export MACOSX_DEPLOYMENT_TARGET="15.0"

echo "=== Packaging Velum ${VERSION} for macOS (${ARCH}) ==="
echo "Rust target  : ${RUST_TARGET}"
echo "Swift triple : ${SWIFT_TRIPLE}"
echo "Output dir   : ${OUT_DIR}"

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    echo "[1/5] Building Rust release binaries (${RUST_TARGET})..."
    (
        cd "${REPO_ROOT}"
        cargo build --release --locked --target "${RUST_TARGET}" \
            -p velumd --bin velumd \
            -p velum-helper --bin velum-helper \
            -p velumctl --bin velumctl
    )

    echo "[2/5] Building Swift release executable (${SWIFT_TRIPLE})..."
    (
        cd "${REPO_ROOT}"
        swift build --package-path swift -c release --triple "${SWIFT_TRIPLE}" --product VelumApp
    )
else
    echo "[1/5] Skipping Rust and Swift builds (--skip-build)"
fi

SWIFT_BIN_DIR="$(cd "${REPO_ROOT}" && swift build --package-path swift -c release --triple "${SWIFT_TRIPLE}" --show-bin-path)"
VELUM_APP_BIN="${SWIFT_BIN_DIR}/VelumApp"
RUST_BIN_DIR="${REPO_ROOT}/target/${RUST_TARGET}/release"
VELUMD_BIN="${RUST_BIN_DIR}/velumd"
HELPER_BIN="${RUST_BIN_DIR}/velum-helper"
VELUMCTL_BIN="${RUST_BIN_DIR}/velumctl"

echo "[3/5] Verifying single-slice '${ARCH}' Mach-O architecture on all 4 binaries..."
for bin in "${VELUM_APP_BIN}" "${VELUMD_BIN}" "${HELPER_BIN}" "${VELUMCTL_BIN}"; do
    if [[ ! -x "${bin}" ]]; then
        echo "error: expected built binary '${bin}' is missing or not executable" >&2
        exit 1
    fi
    actual="$(/usr/bin/lipo -archs "${bin}")"
    if [[ "${actual}" != "${ARCH}" ]]; then
        echo "error: ${bin} carries architectures '${actual}', expected '${ARCH}'" >&2
        exit 1
    fi
done

STAGE_ROOT="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/velum-dmg-stage.XXXXXX")"
cleanup() {
    /bin/rm -rf "${STAGE_ROOT}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

DMG_STAGE="${STAGE_ROOT}/dmg"
APP_DIR="${DMG_STAGE}/Velum.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"
BUNDLE_BIN_DIR="${RESOURCES_DIR}/bin"

echo "[4/5] Assembling and signing Velum.app bundle..."
/bin/mkdir -p "${MACOS_DIR}" "${BUNDLE_BIN_DIR}"

cat > "${CONTENTS_DIR}/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Velum</string>
    <key>CFBundleExecutable</key>
    <string>VelumApp</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>io.github.vcarus.velum</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Velum</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>15.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
EOF
/usr/bin/plutil -lint "${CONTENTS_DIR}/Info.plist" >/dev/null

/bin/cp "${VELUM_APP_BIN}" "${MACOS_DIR}/VelumApp"
/bin/chmod 0755 "${MACOS_DIR}/VelumApp"

for asset in \
    AppIcon.png \
    TrayIconDark.png \
    TrayIconDark@2x.png \
    TrayIconLight.png \
    TrayIconLight@2x.png; do
    src_asset="${REPO_ROOT}/swift/Resources/${asset}"
    if [[ ! -f "${src_asset}" ]]; then
        echo "error: missing required brand asset '${src_asset}'" >&2
        exit 1
    fi
    /bin/cp "${src_asset}" "${RESOURCES_DIR}/${asset}"
done

# Synthesize the 10-slice macOS AppIcon.icns deterministically from swift/Resources/AppIcon.png.
ICONSET_TMP="${STAGE_ROOT}/AppIcon.iconset"
/bin/mkdir -p "${ICONSET_TMP}"
for entry in \
    "icon_16x16.png:16" \
    "icon_16x16@2x.png:32" \
    "icon_32x32.png:32" \
    "icon_32x32@2x.png:64" \
    "icon_128x128.png:128" \
    "icon_128x128@2x.png:256" \
    "icon_256x256.png:256" \
    "icon_256x256@2x.png:512" \
    "icon_512x512.png:512" \
    "icon_512x512@2x.png:1024"; do
    out_name="${entry%%:*}"
    px="${entry##*:}"
    /usr/bin/sips -s format png -z "${px}" "${px}" "${REPO_ROOT}/swift/Resources/AppIcon.png" \
        --out "${ICONSET_TMP}/${out_name}" >/dev/null
done
/usr/bin/iconutil -c icns "${ICONSET_TMP}" -o "${RESOURCES_DIR}/AppIcon.icns"

/bin/cp "${VELUMD_BIN}" "${BUNDLE_BIN_DIR}/velumd"
/bin/cp "${HELPER_BIN}" "${BUNDLE_BIN_DIR}/velum-helper"
/bin/cp "${VELUMCTL_BIN}" "${BUNDLE_BIN_DIR}/velumctl"
/bin/chmod 0755 \
    "${BUNDLE_BIN_DIR}/velumd" \
    "${BUNDLE_BIN_DIR}/velum-helper" \
    "${BUNDLE_BIN_DIR}/velumctl"

/bin/cp "${REPO_ROOT}/docs/Default.conf" "${RESOURCES_DIR}/Default.conf"
/bin/cp "${REPO_ROOT}/script/install-macos.sh" "${RESOURCES_DIR}/install-macos.sh"
/bin/chmod 0755 "${RESOURCES_DIR}/install-macos.sh"
/bin/cp "${REPO_ROOT}/LICENSE" "${RESOURCES_DIR}/LICENSE"
/bin/cp -R "${REPO_ROOT}/docs" "${RESOURCES_DIR}/docs"

# Sign inside-out so inner daemons keep strict `runtime,kill,hard` flags without being overwritten.
/usr/bin/codesign --force --sign "${SIGN_IDENTITY}" --options runtime,kill,hard "${BUNDLE_BIN_DIR}/velumd"
/usr/bin/codesign --force --sign "${SIGN_IDENTITY}" --options runtime,kill,hard "${BUNDLE_BIN_DIR}/velum-helper"
/usr/bin/codesign --force --sign "${SIGN_IDENTITY}" --options runtime "${BUNDLE_BIN_DIR}/velumctl"
/usr/bin/codesign --force --sign "${SIGN_IDENTITY}" --options runtime "${APP_DIR}"
/usr/bin/codesign --verify --deep --strict --verbose=2 "${APP_DIR}"

echo "[5/5] Creating and verifying compressed UDZO DMG..."
/bin/ln -s /Applications "${DMG_STAGE}/Applications"
/bin/mkdir -p "${OUT_DIR}"
DMG_OUT="${OUT_DIR}/Velum-${VERSION}-macos-${ARCH}.dmg"
/bin/rm -f "${DMG_OUT}"

/usr/bin/hdiutil create \
    -volname "Velum ${VERSION}" \
    -srcfolder "${DMG_STAGE}" \
    -ov \
    -format UDZO \
    "${DMG_OUT}"
/usr/bin/hdiutil verify "${DMG_OUT}"

echo "Built and verified: ${DMG_OUT}"
