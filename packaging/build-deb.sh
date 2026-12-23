#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PKG_NAME="sysaudit"
PKG_VER="$(awk -F'"' '/^version = / { print $2; exit }' "${ROOT_DIR}/Cargo.toml")"
ARCH="$(dpkg --print-architecture)"
OUT_DIR="${ROOT_DIR}/dist"
STAGE_DIR=""

cleanup() {
    if [[ -n "${STAGE_DIR}" && -d "${STAGE_DIR}" ]]; then
        rm -rf "${STAGE_DIR}"
    fi
}
trap cleanup EXIT

for cmd in cargo dpkg-deb dpkg; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        printf 'Erreur : commande requise introuvable : %s\n' "${cmd}" >&2
        exit 1
    fi
done

printf '[build-deb] Compilation release de %s %s (%s)...\n' "${PKG_NAME}" "${PKG_VER}" "${ARCH}"
(cd "${ROOT_DIR}" && cargo build --release)

umask 0022
STAGE_DIR="$(mktemp -d)"
chmod 0755 "${STAGE_DIR}"
mkdir -p \
    "${STAGE_DIR}/DEBIAN" \
    "${STAGE_DIR}/usr/bin" \
    "${STAGE_DIR}/etc/sysaudit" \
    "${STAGE_DIR}/usr/share/polkit-1/actions" \
    "${STAGE_DIR}/usr/share/applications" \
    "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps" \
    "${STAGE_DIR}/usr/share/doc/${PKG_NAME}"

install -m 0755 "${ROOT_DIR}/target/release/sysaudit-core" "${STAGE_DIR}/usr/bin/sysaudit-core"
install -m 0755 "${ROOT_DIR}/target/release/sysaudit-privd" "${STAGE_DIR}/usr/bin/sysaudit-privd"
install -m 0755 "${ROOT_DIR}/target/release/sysaudit-gui" "${STAGE_DIR}/usr/bin/sysaudit-gui"
ln -sf sysaudit-gui "${STAGE_DIR}/usr/bin/sysaudit"
install -m 0644 "${ROOT_DIR}/config/false_positives.toml" "${STAGE_DIR}/etc/sysaudit/false_positives.toml"
install -m 0644 "${ROOT_DIR}/config/settings.json" "${STAGE_DIR}/etc/sysaudit/settings.json"
install -m 0644 "${ROOT_DIR}/config/cleaner_rules.toml" "${STAGE_DIR}/etc/sysaudit/cleaner_rules.toml"
install -m 0644 "${ROOT_DIR}/packaging/org.sysaudit.privd.policy" "${STAGE_DIR}/usr/share/polkit-1/actions/org.sysaudit.privd.policy"
install -m 0644 "${ROOT_DIR}/packaging/sysaudit.desktop" "${STAGE_DIR}/usr/share/applications/sysaudit.desktop"
install -m 0644 "${ROOT_DIR}/assets/sysaudit.svg" "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps/sysaudit.svg"
install -m 0644 "${ROOT_DIR}/README.md" "${STAGE_DIR}/usr/share/doc/${PKG_NAME}/README.md"

INSTALLED_SIZE="$(du -sk "${STAGE_DIR}/usr" "${STAGE_DIR}/etc" | awk '{s+=$1} END {print s}')"

cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${PKG_VER}
Section: admin
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: Johan Crokaert <https://github.com/Utaku08/sysaudit>
Depends: libc6, libgl1, libxkbcommon0, libx11-6 | libwayland-client0, policykit-1 | pkexec
Recommends: smartmontools, pciutils, usbutils, x11-xserver-utils, ufw, zenity | kdialog, xdg-utils, iproute2, mokutil
Suggests: flatpak, fwupd, dkms
Description: Suite tout-en-un d'audit, nettoyage et protection Linux 100% Rust
 SysAudit (pre-1.0 beta) réunit en un binaire natif Rust (60 FPS virtualisé, zéro unsafe) :
  - Audit forensique 23/23 modules (matériel, DRM/HDMI/DP, AdGuard/DNS, surcharges
    sysctl/modprobe/systemd/GRUB, durcissement Lynis-like, export LLM-ready) ;
  - Nettoyage (90+ règles + catalogue TOML, dépôts APT .list/DEB822, Wiper, VACUUM) ;
  - Stockage (partitions duf, Treemap dédupliqué hardlinks, doublons 4 étages + cache
    SQLite, liens brisés/0o, Shredder multi-passes) ;
  - Protection (Malware/dpkg -V, FIM baseline SHA-256, Cargo.lock, Quarantaine,
    Privacy Shield, Recovery Centre) & Performance (délais boot, conseils, Mode Jeu v2
    avec EPP & sécurité thermique 85°C) ;
  - Interface 9 langues, 10 thèmes GPU, visibilité police/contraste, palette Ctrl+K.
EOF

printf '/etc/sysaudit/false_positives.toml\n/etc/sysaudit/settings.json\n/etc/sysaudit/cleaner_rules.toml\n' > "${STAGE_DIR}/DEBIAN/conffiles"

cat > "${STAGE_DIR}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/postinst"

cat > "${STAGE_DIR}/DEBIAN/postrm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications || true
fi
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/postrm"

mkdir -p "${OUT_DIR}"
DEB_PATH="${OUT_DIR}/${PKG_NAME}_${PKG_VER}_${ARCH}.deb"
find "${STAGE_DIR}" -type d -exec chmod 0755 {} +
chmod 0755 "${STAGE_DIR}/DEBIAN" "${STAGE_DIR}/DEBIAN/postinst" "${STAGE_DIR}/DEBIAN/postrm"
dpkg-deb --build --root-owner-group "${STAGE_DIR}" "${DEB_PATH}"

printf '[build-deb] Paquet généré : %s\n' "${DEB_PATH}"
if command -v sha256sum >/dev/null 2>&1; then
    (cd "${OUT_DIR}" && sha256sum "$(basename "${DEB_PATH}")" > "$(basename "${DEB_PATH}").sha256")
    cat "${DEB_PATH}.sha256"
fi
dpkg-deb --info "${DEB_PATH}"
