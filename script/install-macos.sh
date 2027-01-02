#!/usr/bin/env bash
# Privilege-separated macOS installer, status inspector, and uninstaller for Velum LaunchDaemons
# (`com.velum.helper` as root and `com.velum.velumd` as `_velum:_velum`). Bundled inside
# `Velum.app/Contents/Resources/install-macos.sh` and usable directly from a source checkout.

set -euo pipefail

SCRIPT_DIR="$(cd "$(/usr/bin/dirname "$0")" && pwd)"
BIN_DIR=""
DEFAULT_CONF_SRC=""
SIGN_IDENTITY="${VELUM_SIGN_IDENTITY:--}"
PURGE_DATA=0

HELPER_LABEL="com.velum.helper"
DAEMON_LABEL="com.velum.velumd"
HELPER_PLIST="/Library/LaunchDaemons/${HELPER_LABEL}.plist"
DAEMON_PLIST="/Library/LaunchDaemons/${DAEMON_LABEL}.plist"
VELUMD_DST="/usr/local/libexec/velum/velumd"
HELPER_DST="/Library/PrivilegedHelperTools/velum-helper"
VELUMCTL_DST="/usr/local/bin/velumctl"
APP_SUPPORT_DIR="/Library/Application Support/Velum"
LOCKDOWN_STATE_DIR="/var/db/velum"
RUN_DIR="/var/run/velum"
DAEMON_RUN_DIR="/var/run/velum/daemon"
LOG_DIR="/var/log/velum"

usage() {
    cat <<'EOF'
Usage: install-macos.sh <install | uninstall | status> [options]

Commands:
  install     Provision _velum:_velum, atomically install hardened velumd/velum-helper/velumctl,
              pin velumd's 40-hex CDHash in com.velum.helper.plist, and bootstrap LaunchDaemons.
  uninstall   Disarm Enhanced Mode/lockdown, bootout LaunchDaemons, and remove installed binaries
              and plists (preserves /Library/Application Support/Velum unless --purge-data).
  status      Report LaunchDaemon state, installed binary CDHash, sockets, and velumctl doctor.

Options:
  --bin-dir <DIR>           Directory containing velumd, velum-helper, and velumctl.
  --default-conf <PATH>     Fallback Default.conf materialized only if profile dir has no .conf.
  --sign-identity <ID>      codesign signing identity (default: "-" ad-hoc, or VELUM_SIGN_IDENTITY).
  --purge-data              (uninstall only) Also remove /Library/Application Support/Velum and
                            /var/db/velum.
  -h, --help                Show this help text.
EOF
}

if [[ $# -lt 1 ]]; then
    usage >&2
    exit 2
fi

COMMAND="$1"
shift

case "${COMMAND}" in
    -h|--help)
        usage
        exit 0
        ;;
    install|uninstall|status)
        ;;
    *)
        echo "error: unknown command '${COMMAND}'" >&2
        usage >&2
        exit 2
        ;;
esac

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir)
            BIN_DIR="${2:?missing path after --bin-dir}"
            shift 2
            ;;
        --default-conf)
            DEFAULT_CONF_SRC="${2:?missing path after --default-conf}"
            shift 2
            ;;
        --sign-identity)
            SIGN_IDENTITY="${2:?missing identity after --sign-identity}"
            shift 2
            ;;
        --purge-data)
            PURGE_DATA=1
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

require_root() {
    if [[ "$(/usr/bin/id -u)" -ne 0 ]]; then
        echo "error: '${COMMAND}' requires root privileges (re-run with sudo)" >&2
        exit 1
    fi
}

resolve_sources() {
    if [[ -z "${BIN_DIR}" ]]; then
        if [[ -x "${SCRIPT_DIR}/bin/velumd" ]]; then
            BIN_DIR="${SCRIPT_DIR}/bin"
        elif [[ -x "${SCRIPT_DIR}/../target/release/velumd" ]]; then
            BIN_DIR="${SCRIPT_DIR}/../target/release"
        else
            echo "error: cannot locate velumd/velum-helper/velumctl (pass --bin-dir <DIR>)" >&2
            exit 1
        fi
    fi

    for name in velumd velum-helper velumctl; do
        if [[ ! -x "${BIN_DIR}/${name}" ]]; then
            echo "error: missing executable binary '${BIN_DIR}/${name}'" >&2
            exit 1
        fi
    done

    if [[ -z "${DEFAULT_CONF_SRC}" ]]; then
        if [[ -f "${SCRIPT_DIR}/Default.conf" ]]; then
            DEFAULT_CONF_SRC="${SCRIPT_DIR}/Default.conf"
        elif [[ -f "${SCRIPT_DIR}/../docs/Default.conf" ]]; then
            DEFAULT_CONF_SRC="${SCRIPT_DIR}/../docs/Default.conf"
        fi
    fi
}

ensure_velum_account() {
    if ! /usr/bin/dscl . -read /Groups/_velum >/dev/null 2>&1; then
        local velum_id=397
        while /usr/bin/dscl . -list /Users UniqueID | /usr/bin/awk '{print $2}' | /usr/bin/grep -qx "${velum_id}" \
           || /usr/bin/dscl . -list /Groups PrimaryGroupID | /usr/bin/awk '{print $2}' | /usr/bin/grep -qx "${velum_id}"; do
            velum_id=$((velum_id + 1))
        done
        /usr/bin/dscl . -create /Groups/_velum
        /usr/bin/dscl . -create /Groups/_velum PrimaryGroupID "${velum_id}"
        /usr/bin/dscl . -create /Groups/_velum Password "*"
    fi

    local velum_gid
    velum_gid="$(/usr/bin/dscl . -read /Groups/_velum PrimaryGroupID | /usr/bin/awk '{print $2}')"
    if ! /usr/bin/dscl . -read /Users/_velum >/dev/null 2>&1; then
        /usr/bin/dscl . -create /Users/_velum
        /usr/bin/dscl . -create /Users/_velum UniqueID "${velum_gid}"
        /usr/bin/dscl . -create /Users/_velum PrimaryGroupID "${velum_gid}"
        /usr/bin/dscl . -create /Users/_velum UserShell /usr/bin/false
        /usr/bin/dscl . -create /Users/_velum NFSHomeDirectory /var/empty
        /usr/bin/dscl . -create /Users/_velum RealName "Velum Proxy Engine"
        /usr/bin/dscl . -create /Users/_velum Password "*"
    fi
}

install_atomic_binary() {
    local src="$1"
    local dst="$2"
    local sign_mode="$3"
    local staged="${dst}.new"

    /bin/cp -p "${src}" "${staged}"
    /usr/sbin/chown root:wheel "${staged}"
    /bin/chmod 0755 "${staged}"

    local preserve_existing_dev_sig=0
    if [[ "${SIGN_IDENTITY}" == "-" ]]; then
        if /usr/bin/codesign --verify --strict "${staged}" >/dev/null 2>&1 \
           && /usr/bin/codesign -dvvv "${staged}" 2>&1 | /usr/bin/grep -q '^Authority='; then
            preserve_existing_dev_sig=1
        fi
    fi

    if [[ "${preserve_existing_dev_sig}" -eq 0 ]]; then
        if [[ "${sign_mode}" == "hardened" ]]; then
            /usr/bin/codesign --force --sign "${SIGN_IDENTITY}" --options runtime,kill,hard "${staged}"
        else
            /usr/bin/codesign --force --sign "${SIGN_IDENTITY}" --options runtime "${staged}"
        fi
    fi
    /usr/bin/codesign --verify --strict "${staged}"

    if [[ -f "${dst}" ]]; then
        /bin/cp -p "${dst}" "${dst}.prev"
    fi
    /bin/mv -f "${staged}" "${dst}"
}

write_launchd_plists() {
    local cdhash="$1"
    local helper_tmp="${HELPER_PLIST}.new"
    local daemon_tmp="${DAEMON_PLIST}.new"

    cat > "${helper_tmp}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${HELPER_LABEL}</string>
    <key>UserName</key>
    <string>root</string>
    <key>GroupName</key>
    <string>wheel</string>
    <key>ProgramArguments</key>
    <array>
        <string>${HELPER_DST}</string>
        <string>--engine-socket</string>
        <string>/var/run/velum/helper-engine.sock</string>
        <string>--admin-socket</string>
        <string>/var/run/velum/helper-admin.sock</string>
        <string>--state-file</string>
        <string>/var/db/velum/lockdown-state.json</string>
        <string>--velum-user</string>
        <string>_velum</string>
        <string>--velumd-path</string>
        <string>${VELUMD_DST}</string>
        <string>--velumd-cdhash-hex</string>
        <string>${cdhash}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>1</integer>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>StandardOutPath</key>
    <string>${LOG_DIR}/velum-helper.log</string>
    <key>StandardErrorPath</key>
    <string>${LOG_DIR}/velum-helper.err.log</string>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>16384</integer>
    </dict>
    <key>HardResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>16384</integer>
    </dict>
</dict>
</plist>
EOF

    cat > "${daemon_tmp}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${DAEMON_LABEL}</string>
    <key>UserName</key>
    <string>_velum</string>
    <key>GroupName</key>
    <string>_velum</string>
    <key>ProgramArguments</key>
    <array>
        <string>${VELUMD_DST}</string>
        <string>--config</string>
        <string>${APP_SUPPORT_DIR}/default.conf</string>
        <string>--control-socket</string>
        <string>/var/run/velum/daemon/velumd.sock</string>
        <string>--helper-engine-socket</string>
        <string>/var/run/velum/helper-engine.sock</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>1</integer>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>StandardOutPath</key>
    <string>${LOG_DIR}/velumd.log</string>
    <key>StandardErrorPath</key>
    <string>${LOG_DIR}/velumd.err.log</string>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
    <key>HardResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
</dict>
</plist>
EOF

    /usr/sbin/chown root:wheel "${helper_tmp}" "${daemon_tmp}"
    /bin/chmod 0644 "${helper_tmp}" "${daemon_tmp}"
    /usr/bin/plutil -lint "${helper_tmp}" >/dev/null
    /usr/bin/plutil -lint "${daemon_tmp}" >/dev/null
    /bin/mv -f "${helper_tmp}" "${HELPER_PLIST}"
    /bin/mv -f "${daemon_tmp}" "${DAEMON_PLIST}"
}

cmd_install() {
    require_root
    resolve_sources

    echo "[1/5] Provisioning dedicated _velum:_velum system account..."
    ensure_velum_account

    echo "[2/5] Preparing privileged and unprivileged runtime directories..."
    /bin/mkdir -p -m 0755 \
        /usr/local/libexec/velum \
        /Library/PrivilegedHelperTools \
        /usr/local/bin \
        "${RUN_DIR}" \
        "${DAEMON_RUN_DIR}" \
        "${LOG_DIR}"
    /bin/mkdir -p -m 0700 "${LOCKDOWN_STATE_DIR}" "${APP_SUPPORT_DIR}"
    /usr/sbin/chown root:wheel /usr/local/libexec/velum /Library/PrivilegedHelperTools "${RUN_DIR}" "${LOCKDOWN_STATE_DIR}"
    /usr/sbin/chown _velum:_velum "${DAEMON_RUN_DIR}" "${LOG_DIR}" "${APP_SUPPORT_DIR}"

    if [[ -n "${DEFAULT_CONF_SRC}" && -f "${DEFAULT_CONF_SRC}" ]]; then
        if ! /usr/bin/find "${APP_SUPPORT_DIR}" -maxdepth 1 -type f -name '*.conf' -print -quit | /usr/bin/grep -q .; then
            echo "      Materializing initial ${APP_SUPPORT_DIR}/default.conf from ${DEFAULT_CONF_SRC}"
            /bin/cp "${DEFAULT_CONF_SRC}" "${APP_SUPPORT_DIR}/default.conf.new"
            /usr/sbin/chown _velum:_velum "${APP_SUPPORT_DIR}/default.conf.new"
            /bin/chmod 0600 "${APP_SUPPORT_DIR}/default.conf.new"
            /bin/mv -f "${APP_SUPPORT_DIR}/default.conf.new" "${APP_SUPPORT_DIR}/default.conf"
        fi
    fi

    echo "[3/5] Performing atomic hardened codesign install..."
    install_atomic_binary "${BIN_DIR}/velumd" "${VELUMD_DST}" "hardened"
    install_atomic_binary "${BIN_DIR}/velum-helper" "${HELPER_DST}" "hardened"
    install_atomic_binary "${BIN_DIR}/velumctl" "${VELUMCTL_DST}" "runtime"

    local velumd_cdhash
    velumd_cdhash="$(/usr/bin/codesign -dvvv "${VELUMD_DST}" 2>&1 | /usr/bin/awk -F= '/^CDHash=/{print $2; exit}')"
    if [[ ! "${velumd_cdhash}" =~ ^[0-9a-fA-F]{40}$ ]]; then
        echo "error: failed to extract 40-hex CDHash from ${VELUMD_DST} (got '${velumd_cdhash}')" >&2
        exit 1
    fi
    echo "      Pinned velumd CDHash: ${velumd_cdhash}"

    echo "[4/5] Writing LaunchDaemon plists..."
    write_launchd_plists "${velumd_cdhash}"

    echo "[5/5] Bootstrapping LaunchDaemons..."
    /bin/launchctl bootout "system/${DAEMON_LABEL}" >/dev/null 2>&1 || true
    /bin/launchctl bootout "system/${HELPER_LABEL}" >/dev/null 2>&1 || true
    # Clear any persisted `launchctl disable` override from a previous `uninstall` BEFORE calling
    # `bootstrap`, because macOS 15 `launchd` rejects disabled jobs with `5: Input/output error`.
    /bin/launchctl enable "system/${HELPER_LABEL}" >/dev/null 2>&1 || true
    /bin/launchctl enable "system/${DAEMON_LABEL}" >/dev/null 2>&1 || true
    /bin/launchctl bootstrap system "${HELPER_PLIST}"
    /bin/launchctl kickstart -k "system/${HELPER_LABEL}" >/dev/null 2>&1 || true

    for _ in $(/usr/bin/seq 1 25); do
        if [[ -S "/var/run/velum/helper-engine.sock" ]]; then
            break
        fi
        /bin/sleep 0.2
    done

    /bin/launchctl bootstrap system "${DAEMON_PLIST}"
    /bin/launchctl kickstart -k "system/${DAEMON_LABEL}" >/dev/null 2>&1 || true

    echo "Velum LaunchDaemons installed and started."
    echo "Verify health with: velumctl doctor"
}

cmd_uninstall() {
    require_root

    echo "[1/3] Disarming Enhanced Mode, system proxy, and lockdown..."
    if [[ -x "${VELUMCTL_DST}" ]]; then
        "${VELUMCTL_DST}" enhanced-mode off >/dev/null 2>&1 || true
        "${VELUMCTL_DST}" system-proxy off >/dev/null 2>&1 || true
        "${VELUMCTL_DST}" lockdown off >/dev/null 2>&1 || true
    fi

    echo "[2/3] Stopping LaunchDaemons and clearing temporary network state..."
    /bin/launchctl bootout "system/${DAEMON_LABEL}" >/dev/null 2>&1 || true
    /bin/launchctl bootout "system/${HELPER_LABEL}" >/dev/null 2>&1 || true
    /bin/launchctl disable "system/${DAEMON_LABEL}" >/dev/null 2>&1 || true
    /bin/launchctl disable "system/${HELPER_LABEL}" >/dev/null 2>&1 || true
    /sbin/pfctl -a com.velum -F all >/dev/null 2>&1 || true
    if [[ -f /etc/pf.conf ]]; then
        /sbin/pfctl -R -f /etc/pf.conf >/dev/null 2>&1 || true
    fi
    for blk in 1.0.0.0/8 2.0.0.0/7 4.0.0.0/6 8.0.0.0/5 16.0.0.0/4 32.0.0.0/3 64.0.0.0/2 128.0.0.0/1; do
        /sbin/route -n delete -inet -net "${blk}" -ifp lo0 >/dev/null 2>&1 || true
    done
    for cidr in 0.0.0.0/1 128.0.0.0/1 0.0.0.0/8 1.0.0.0/9 1.128.0.0/9 2.0.0.0/8 3.0.0.0/8 4.0.0.0/7 6.0.0.0/7 8.0.0.0/6 12.0.0.0/6 16.0.0.0/5 24.0.0.0/5 32.0.0.0/4 48.0.0.0/4 64.0.0.0/3 96.0.0.0/3 128.0.0.0/2 192.0.0.0/2; do
        /sbin/route -n delete -inet -net "${cidr}" >/dev/null 2>&1 || true
    done
    for cidr6 in \
        ::/1 8000::/1 ::/2 4000::/2 8000::/2 c000::/2 \
        40::/10 80::/9 100::/8 200::/7 400::/6 800::/5 1000::/4 2000::/3 4000::/2 \
        8000::/2 c000::/3 e000::/4 f000::/5 f800::/6 fc00::/7 fe00::/9 fec0::/10 \
        40::/11 60::/11 80::/10 c0::/10 100::/9 180::/9 200::/8 300::/8 400::/7 600::/7 \
        800::/6 c00::/6 1000::/5 1800::/5 2000::/4 3000::/4 4000::/3 6000::/3 8000::/3 a000::/3 \
        c000::/4 d000::/4 e000::/5 e800::/5 f000::/6 f400::/6 f800::/7 fa00::/7 fc00::/8 fd00::/8 \
        fe00::/10 fe40::/10 fec0::/11 fee0::/11; do
        /sbin/route -n delete -inet6 -net "${cidr6}" >/dev/null 2>&1 || true
    done
    /usr/sbin/scutil <<'SC' >/dev/null 2>&1 || true
remove State:/Network/Service/com.velum.dns/DNS
remove State:/Network/Service/com.velum.dns/IPv4
remove State:/Network/Service/com.velum.dns/IPv6
remove State:/Network/Service/com.velum.dns/Proxies
quit
SC
    /bin/rm -rf "${RUN_DIR}"
    /bin/rm -f "${LOCKDOWN_STATE_DIR}/lockdown-state.json"

    echo "[3/3] Removing LaunchDaemon plists and installed binaries..."
    /bin/rm -f \
        "${HELPER_PLIST}" "${HELPER_PLIST}.new" \
        "${DAEMON_PLIST}" "${DAEMON_PLIST}.new" \
        "${VELUMD_DST}" "${VELUMD_DST}.prev" "${VELUMD_DST}.new" \
        "${HELPER_DST}" "${HELPER_DST}.prev" "${HELPER_DST}.new" \
        "${VELUMCTL_DST}" "${VELUMCTL_DST}.prev" "${VELUMCTL_DST}.new"

    if [[ "${PURGE_DATA}" -eq 1 ]]; then
        /bin/rm -rf "${APP_SUPPORT_DIR}" "${LOCKDOWN_STATE_DIR}" "${LOG_DIR}"
        echo "Removed Velum LaunchDaemons, binaries, profiles, and state."
    else
        echo "Removed Velum LaunchDaemons and binaries (preserved ${APP_SUPPORT_DIR})."
    fi
}

cmd_status() {
    echo "=== LaunchDaemons ==="
    for label in "${HELPER_LABEL}" "${DAEMON_LABEL}"; do
        if /bin/launchctl print "system/${label}" >/dev/null 2>&1; then
            state="$(/bin/launchctl print "system/${label}" 2>/dev/null | /usr/bin/awk '/state =/{print $3; exit}')"
            pid="$(/bin/launchctl print "system/${label}" 2>/dev/null | /usr/bin/awk '/pid =/{print $3; exit}')"
            echo "${label}: loaded (state=${state:-unknown}, pid=${pid:-none})"
        else
            echo "${label}: not loaded"
        fi
    done

    echo "=== Binaries and CDHash ==="
    if [[ -x "${VELUMD_DST}" ]]; then
        cdhash="$(/usr/bin/codesign -dvvv "${VELUMD_DST}" 2>&1 | /usr/bin/awk -F= '/^CDHash=/{print $2; exit}')"
        echo "velumd      : ${VELUMD_DST} (CDHash=${cdhash:-unknown})"
    else
        echo "velumd      : not installed"
    fi
    if [[ -x "${HELPER_DST}" ]]; then
        echo "velum-helper: ${HELPER_DST}"
    else
        echo "velum-helper: not installed"
    fi
    if [[ -x "${VELUMCTL_DST}" ]]; then
        echo "velumctl    : ${VELUMCTL_DST} ($("${VELUMCTL_DST}" --version 2>/dev/null || echo unknown))"
    else
        echo "velumctl    : not installed"
    fi

    echo "=== Sockets ==="
    for sock in /var/run/velum/daemon/velumd.sock /var/run/velum/helper-engine.sock /var/run/velum/helper-admin.sock; do
        if [[ -S "${sock}" ]]; then
            echo "${sock}: present"
        else
            echo "${sock}: absent"
        fi
    done

    if [[ -x "${VELUMCTL_DST}" ]]; then
        echo "=== velumctl doctor ==="
        "${VELUMCTL_DST}" doctor || true
    fi
}

case "${COMMAND}" in
    install) cmd_install ;;
    uninstall) cmd_uninstall ;;
    status) cmd_status ;;
esac
