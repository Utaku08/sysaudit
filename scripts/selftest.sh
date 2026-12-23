#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TMP_OUT="$(mktemp -d)"

cleanup() {
    rm -rf "${TMP_OUT}"
}
trap cleanup EXIT

cd "${ROOT_DIR}"

PKG_VER="$(awk -F'"' '/^version = / { print $2; exit }' "${ROOT_DIR}/Cargo.toml")"

printf '=== [1/5] cargo test (workspace complet 7 crates — v%s) ===\n' "${PKG_VER}"
cargo test --workspace

printf '\n=== [2/5] cargo clippy (lints stricts zéro warning) ===\n'
if cargo clippy --version >/dev/null 2>&1; then
    cargo clippy --workspace --all-targets -- -D warnings
else
    printf 'Info : clippy non installé, étape ignorée.\n'
fi

printf '\n=== [3/5] Validation exhaustivité 23/23 (profil full, lecture seule) ===\n'
cargo run --quiet -p sysaudit-core -- \
    --profile full \
    --format both \
    --redact \
    --no-history \
    --fp-config "${ROOT_DIR}/config/false_positives.toml" \
    --out-dir "${TMP_OUT}"

JSON_FILE="$(find "${TMP_OUT}" -maxdepth 1 -name '*.json' | head -n 1)"
MD_FILE="$(find "${TMP_OUT}" -maxdepth 1 -name '*.md' | head -n 1)"

if [[ -z "${JSON_FILE}" || -z "${MD_FILE}" ]]; then
    printf 'ERREUR : fichiers JSON ou Markdown non générés.\n' >&2
    exit 1
fi

python3 - "${JSON_FILE}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
comp = data["completeness"]
assert comp["is_complete"] is True, f"Audit incomplet: {comp}"
assert len(comp["executed_modules"]) == 23, f"Attendu 23 modules, reçu {len(comp['executed_modules'])}"
assert len(comp["missing_modules"]) == 0, f"Modules manquants: {comp['missing_modules']}"
assert data["hostname"] == "REDACTED-HOST", "Anonymisation --redact échouée"
print(f"OK : 23/23 modules exécutés, {comp['total_checks']} tests, score={data['health']['score']}/100 ({data['health']['grade']}), FP exclus={comp['false_positive_checks']}")
PY

printf '\n=== [4/5] Audit statique workspace (zéro unsafe / unwrap / expect / panic) ===\n'
python3 - "${ROOT_DIR}" <<'PY'
import os, re, sys

root = sys.argv[1]
expected_crates = [
    "sysaudit-protocol",
    "sysaudit-core",
    "sysaudit-privd",
    "sysaudit-cleaner",
    "sysaudit-storage",
    "sysaudit-guard",
    "sysaudit-gui",
]
with open(os.path.join(root, "Cargo.toml"), "r", encoding="utf-8") as f:
    cargo_toml = f.read()
for crate in expected_crates:
    assert f'"crates/{crate}"' in cargo_toml, f"Crate manquante dans Cargo.toml: {crate}"

forbidden = [
    (r"\bunsafe\s*\{", "unsafe block"),
    (r"\.unwrap\(", ".unwrap()"),
    (r"\.expect\(", ".expect()"),
    (r"\bpanic!\(", "panic!()"),
    (r"\btodo!\(", "todo!()"),
    (r"\bunimplemented!\(", "unimplemented!()"),
]
violations = []
rs_count = 0
for crate in expected_crates:
    src_dir = os.path.join(root, "crates", crate, "src")
    for dp, _, fns in os.walk(src_dir):
        for fn in sorted(fns):
            if not fn.endswith(".rs"):
                continue
            rs_count += 1
            path = os.path.join(dp, fn)
            with open(path, "r", encoding="utf-8") as f:
                text = f.read()
            for pat, label in forbidden:
                if re.search(pat, text):
                    violations.append(f"{os.path.relpath(path, root)}: {label}")

assert not violations, f"Violations lints de sûreté: {violations}"
stale = []
for crate in expected_crates:
    src_dir = os.path.join(root, "crates", crate, "src")
    for dp, _, fns in os.walk(src_dir):
        for fn in sorted(fns):
            if not fn.endswith(".rs"):
                continue
            path = os.path.join(dp, fn)
            with open(path, "r", encoding="utf-8") as f:
                for lineno, line in enumerate(f, 1):
                    if re.search(r"SysAudit\s+v1[2-5]", line):
                        stale.append(f"{os.path.relpath(path, root)}:{lineno}")
assert not stale, f"Chaînes de version obsolètes v12–v15 détectées: {stale}"
import json as _json, tomllib as _tomllib
with open(os.path.join(root, "config/settings.json"), "r", encoding="utf-8") as f:
    _json.load(f)
with open(os.path.join(root, "config/cleaner_rules.toml"), "rb") as f:
    _rules_cfg = _tomllib.load(f)
assert len(_rules_cfg.get("rules", [])) >= 10, "cleaner_rules.toml incomplet"
print(f"OK : {len(expected_crates)} crates ({rs_count} fichiers .rs), 0 unsafe/unwrap, 0 version obsolète, settings.json & cleaner_rules.toml valides")
PY

printf '\n=== [5/5] Validation syntaxe packaging (Bash, Polkit XML, SVG & .desktop) ===\n'
bash -n "${ROOT_DIR}/install.sh"
bash -n "${ROOT_DIR}/packaging/build-deb.sh"
bash -n "${ROOT_DIR}/scripts/cleanup-legacy.sh"
bash -n "${ROOT_DIR}/scripts/selftest.sh"
python3 - "${ROOT_DIR}" <<'PY'
import os, sys, xml.etree.ElementTree as ET
root = sys.argv[1]
ET.parse(os.path.join(root, "packaging/org.sysaudit.privd.policy"))
ET.parse(os.path.join(root, "assets/sysaudit.svg"))
with open(os.path.join(root, "packaging/sysaudit.desktop"), "r", encoding="utf-8") as f:
    desktop = f.read()
for req in ["[Desktop Entry]", "Exec=sysaudit-gui", "Icon=sysaudit", "Type=Application"]:
    assert req in desktop, f"Champ manquant dans sysaudit.desktop: {req}"
print("OK : XML Polkit, SVG & sysaudit.desktop valides")
PY

printf '\n=== TOUS LES TESTS DE NON-RÉGRESSION SYSAUDIT v%s SONT AU VERT ===\n' "${PKG_VER}"
