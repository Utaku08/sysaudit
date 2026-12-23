#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

APPLY=0
TARGET_DIR="${1:-.}"

if [[ "${1:-}" == "--apply" ]]; then
    APPLY=1
    TARGET_DIR="${2:-.}"
elif [[ "${2:-}" == "--apply" ]]; then
    APPLY=1
fi

LEGACY_ITEMS=(
    "bin"
    "capture"
    "gui"
    "inbox"
    "investigation.cany"
    "lib"
    "modules"
    "reference"
    "share"
    "sources"
    "tests"
    "tui"
    "__pycache__"
    "build-activity.log"
    "build-deb.sh"
    "CHANGES.md"
    "craft.json"
    "feed.json"
    "sysaudit"
    "sysaudit-core"
    "sysaudit-etape4-apercu.tar.gz.sha256"
    "transcript.json"
    "usage.json"
    "validation_etape4.md"
    "VALIDATION_ETAPE4.md"
    "VALIDATION_ETAPE5.md"
    "VALIDATION_ETAPE5_REV2.md"
    "VALIDATION_ETAPE5_REV3.md"
    "VALIDATION_ETAPE6.md"
    "VALIDATION_REPRISE.md"
)

printf '[cleanup-legacy] Répertoire cible : %s\n' "${TARGET_DIR}"
if [[ "${APPLY}" -eq 0 ]]; then
    printf '[cleanup-legacy] Mode SIMULATION (--dry-run). Relancer avec --apply pour supprimer.\n'
fi

FOUND=0
for item in "${LEGACY_ITEMS[@]}"; do
    path="${TARGET_DIR}/${item}"
    if [[ -e "${path}" ]]; then
        FOUND=$((FOUND + 1))
        if [[ "${APPLY}" -eq 1 ]]; then
            rm -rf -- "${path}"
            printf '  [SUPPRIMÉ] %s\n' "${path}"
        else
            printf '  [À SUPPRIMER] %s\n' "${path}"
        fi
    fi
done

if [[ "${FOUND}" -eq 0 ]]; then
    printf '[cleanup-legacy] Aucun artefact résiduel v10/v11 détecté.\n'
fi
