#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_VER="$(awk -F'"' '/^version = / { print $2; exit }' "${SCRIPT_DIR}/Cargo.toml")"
PREFIX="${PREFIX:-/usr/local}"
BIN_DIR="${PREFIX}/bin"
CONFIG_DIR="/etc/sysaudit"
POLKIT_DIR="/usr/share/polkit-1/actions"
DESKTOP_DIR="/usr/share/applications"
ICON_DIR="/usr/share/icons/hicolor/scalable/apps"

ACTION="install"
SKIP_BUILD=0

usage() {
    cat <<EOF
Usage: ./install.sh [OPTIONS] (SysAudit v${PKG_VER})
  --prefix <dir>    Préfixe d'installation (défaut: /usr/local)
  --skip-build      Ne pas relancer cargo build --release
  --uninstall       Désinstaller SysAudit v${PKG_VER} proprement
  -h, --help        Afficher cette aide
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            PREFIX="$2"
            BIN_DIR="${PREFIX}/bin"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --uninstall)
            ACTION="uninstall"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Option inconnue : %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

run_root() {
    if [[ "${EUID}" -eq 0 ]]; then
        "$@"
    else
        sudo "$@"
    fi
}

if [[ "${ACTION}" == "uninstall" ]]; then
    printf '[SysAudit] Désinstallation depuis %s...\n' "${PREFIX}"
    run_root rm -f \
        "${BIN_DIR}/sysaudit-core" \
        "${BIN_DIR}/sysaudit-privd" \
        "${BIN_DIR}/sysaudit-gui" \
        "${BIN_DIR}/sysaudit" \
        "${POLKIT_DIR}/org.sysaudit.privd.policy" \
        "${DESKTOP_DIR}/sysaudit.desktop" \
        "${ICON_DIR}/sysaudit.svg"
    if command -v update-desktop-database >/dev/null 2>&1; then
        run_root update-desktop-database "${DESKTOP_DIR}" || true
    fi
    printf '[SysAudit] Désinstallation terminée (configuration %s et base SQLite conservées).\n' "${CONFIG_DIR}"
    exit 0
fi

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    if ! command -v cargo >/dev/null 2>&1; then
        printf 'Erreur : cargo est introuvable dans PATH. Installer Rust (rustup) d'\''abord.\n' >&2
        exit 1
    fi
    printf '[SysAudit] Compilation release v%s (workspace 7 crates)...\n' "${PKG_VER}"
    (cd "${SCRIPT_DIR}" && cargo build --release)
fi

for bin in sysaudit-core sysaudit-privd sysaudit-gui; do
    if [[ ! -x "${SCRIPT_DIR}/target/release/${bin}" ]]; then
        printf 'Erreur : binaire manquant %s/target/release/%s\n' "${SCRIPT_DIR}" "${bin}" >&2
        exit 1
    fi
done

printf '[SysAudit] Installation des binaires dans %s...\n' "${BIN_DIR}"
if [[ "${BIN_DIR}" != "/usr/bin" && -e "/usr/bin/sysaudit-gui" ]]; then
    printf '[AVERTISSEMENT] /usr/bin/sysaudit-gui existe déjà (paquet .deb) : %s/sysaudit-gui va le masquer dans PATH (préférez --prefix /usr ou ./packaging/build-deb.sh).\n' "${BIN_DIR}" >&2
elif [[ "${BIN_DIR}" == "/usr/bin" && -e "/usr/local/bin/sysaudit-gui" ]]; then
    printf '[AVERTISSEMENT] /usr/local/bin/sysaudit-gui existe et masque /usr/bin/sysaudit-gui dans PATH.\n' >&2
fi
run_root install -d -m 0755 "${BIN_DIR}" "${CONFIG_DIR}" "${POLKIT_DIR}" "${DESKTOP_DIR}" "${ICON_DIR}"
run_root install -m 0755 "${SCRIPT_DIR}/target/release/sysaudit-core" "${BIN_DIR}/sysaudit-core"
run_root install -m 0755 "${SCRIPT_DIR}/target/release/sysaudit-privd" "${BIN_DIR}/sysaudit-privd"
run_root install -m 0755 "${SCRIPT_DIR}/target/release/sysaudit-gui" "${BIN_DIR}/sysaudit-gui"
run_root ln -sf "${BIN_DIR}/sysaudit-gui" "${BIN_DIR}/sysaudit"

if [[ ! -f "${CONFIG_DIR}/false_positives.toml" ]]; then
    run_root install -m 0644 "${SCRIPT_DIR}/config/false_positives.toml" "${CONFIG_DIR}/false_positives.toml"
else
    printf '[SysAudit] Configuration existante conservée : %s/false_positives.toml\n' "${CONFIG_DIR}"
fi
if [[ ! -f "${CONFIG_DIR}/settings.json" ]]; then
    run_root install -m 0644 "${SCRIPT_DIR}/config/settings.json" "${CONFIG_DIR}/settings.json"
else
    printf '[SysAudit] Préférences JSON conservées : %s/settings.json\n' "${CONFIG_DIR}"
fi
if [[ ! -f "${CONFIG_DIR}/cleaner_rules.toml" ]]; then
    run_root install -m 0644 "${SCRIPT_DIR}/config/cleaner_rules.toml" "${CONFIG_DIR}/cleaner_rules.toml"
else
    printf '[SysAudit] Règles nettoyage TOML conservées : %s/cleaner_rules.toml\n' "${CONFIG_DIR}"
fi

run_root install -m 0644 "${SCRIPT_DIR}/packaging/org.sysaudit.privd.policy" "${POLKIT_DIR}/org.sysaudit.privd.policy"
run_root install -m 0644 "${SCRIPT_DIR}/packaging/sysaudit.desktop" "${DESKTOP_DIR}/sysaudit.desktop"
run_root install -m 0644 "${SCRIPT_DIR}/assets/sysaudit.svg" "${ICON_DIR}/sysaudit.svg"

if command -v update-desktop-database >/dev/null 2>&1; then
    run_root update-desktop-database "${DESKTOP_DIR}" || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    run_root gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi

printf '[SysAudit] Installation v%s terminée avec succès.\n' "${PKG_VER}"
printf '  - Interface graphique : sysaudit (ou sysaudit-gui)\n'
printf '  - Audit CLI           : sudo sysaudit-core --profile full --format both\n'
