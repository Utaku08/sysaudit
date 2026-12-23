# SysAudit

![Status: v0.9.0 — Public Beta](https://img.shields.io/badge/status-v0.9.0%20%E2%80%94%20Active%20Development%20%2F%20Public%20Beta-blue)
![Rust: 100% Pure Rust • 0 unsafe • GPL-3.0](https://img.shields.io/badge/Rust-100%25%20Pure%20Rust%20%E2%80%A2%200%20unsafe%20%E2%80%A2%20GPL--3.0-orange)
![Platform: Debian / Ubuntu / Linux Mint](https://img.shields.io/badge/Linux-Debian%20%2F%20Ubuntu%20%2F%20Mint-informational)

**SysAudit** is a fast, native, all-in-one Linux forensic auditing, system cleaning, storage analysis, security guarding, and performance tuning suite written in **100% pure Rust** (`0 unsafe`, zero `.unwrap()`/`.expect()`/`panic!()`).

Built with `egui` and virtualized 60 FPS tables, SysAudit offers a lightweight native alternative to heavy Electron or Python maintenance suites — combining **read-only forensic auditing** with **safe, reversible system maintenance** under strict privilege separation.

---

## Screenshots

| Dashboard | Forensic Audit |
| :---: | :---: |
| ![SysAudit unified dashboard](Images/principal.png) | ![Forensic audit module view](Images/audit.png) |

| System Cleaner | Storage & Treemap |
| :---: | :---: |
| ![System cleaner rules and APT manager](Images/Clean.png) | ![Storage mounts, treemap, and duplicate finder](Images/stockage.png) |

| Security & Protection | Performance & GameMode |
| :---: | :---: |
| ![Security guard, FIM, and quarantine](Images/Protection.png) | ![Boot analyzer, services, and GameMode](Images/Performance.png) |

| AI Assistant | Settings & Themes |
| :---: | :---: |
| ![AI assistant integration](Images/IA.png) | ![Appearance, typography, and language settings](Images/setting.png) |

---

## Complete Feature Breakdown

### Forensic Audit Engine (`sysaudit-core`)
- **3 Scan Profiles**: `Quick` (10 modules), `Smart` (18 modules), and `Full` (23 modules) executed in parallel via `rayon` with a shared `AuditContext`.
- **Deep Linux Coverage**: hardware, DRM/HDMI/DP/EDID, AdGuard/DNS/VPN, APT/Flatpak/DKMS, NVMe/SMART/TRIM, `sysctl.d`/`modprobe.d`/`systemd`/`udev`/`GRUB` overrides, and Lynis-like hardening probes.
- **False-Positive Engine**: customizable `/etc/sysaudit/false_positives.toml` rules keep matched findings visible while excluding them from the `SysHealth` score/grade.
- **Privacy-Safe Exports**: built-in `--redact` anonymization and LLM-ready Markdown / JSON v2 reports, plus local SQLite audit history.

### System Cleaner (`sysaudit-cleaner`)
- **90+ Built-in Rules + Extensible TOML**: combine compiled rules with `/etc/sysaudit/cleaner_rules.toml` (plus user overrides in `~/.config/sysaudit/cleaner_rules.toml`), regex filtering, and case-insensitive exclusions.
- **APT Repository Manager**: inspect and toggle legacy `.list` and modern DEB822 `.sources` files.
- **Maintenance Utilities**: cancellable **Free Space Wiper** (RAII guard + safety reserve), **SQLite `VACUUM`**, DNS cache flush, and leftover app residue detection.

### Storage & Deduplication (`sysaudit-storage`)
- **Disk & Inode Overview**: `duf`-style partition and inode usage table.
- **Interactive Treemap**: binary treemap with `(dev, ino)` hardlink deduplication.
- **4-Stage SHA-256 Duplicate Finder**: fast size → partial hash → full SHA-256 pipeline backed by a persistent SQLite hash cache.
- **Cleanup Tools**: broken symlink and 0-byte file scanner, plus a multi-pass **Shredder** (1/3/7 passes) and storage snapshots.

### Security & Guard (`sysaudit-guard`)
- **Threat & Integrity Scanning**: malware heuristics & `dpkg -V` verification, SQLite **File Integrity Monitoring (FIM)** baseline, and **Persistence** audit.
- **Offline `Cargo.lock` Audit**: checks local Rust lockfiles for known advisory subsets and duplicate crate versions.
- **Reversible Protection**: **Quarantine** (`0000` permissions + restore log), Linux **Privacy Shield**, and a 1-click **Recovery Centre**.

### Performance & Gaming (`sysaudit-guard`)
- **Boot Analyzer**: `critical-chain` timeline, sourced factual recommendations, and reversible systemd drop-in start delays.
- **Services & Updates**: virtualized systemd Services table and unified Software Updater.
- **GameMode v2 & Scheduler**: CPU governor & EPP tuning, `systemd-inhibit` screen/idle lock, 85 °C thermal cutoff, and `systemd --user` scheduled tasks.

### Modern Native UI (`sysaudit-gui`)
- **60 FPS Virtualized UI**: built with `egui` / `egui_extras::TableBuilder` and zero blocking I/O on the render thread.
- **Workflow & Accessibility**: `Ctrl+K` quick command palette, 10 GPU gradient themes, global font size/color/contrast controls, and 9 languages (`FR`, `EN`, `ES`, `DE`, `NL`, `IT`, `PT`, `PL`, `TR`).
- **Encrypted Vault & AI**: `ChaCha20-Poly1305` + `Argon2id` AEAD secret vault and built-in integration for 10 AI providers.

---

## Architecture & Security Design

| Crate | Responsibility |
| :--- | :--- |
| `sysaudit-protocol` | JSON v2 report schema, IPC JSON-Lines contract, `SysHealth` scoring, false-positive engine, shared types |
| `sysaudit-core` | Parallel 23-module audit engine (`rayon`), `--redact` sanitizer, Markdown/JSON export, SQLite history |
| `sysaudit-privd` | Privileged helper daemon (`SO_PEERCRED`, `0600` Unix socket, parent PID watchdog, AEAD vault) |
| `sysaudit-cleaner` | 90+ built-in + TOML cleaning rules, APT `.list`/DEB822 manager, Free Space Wiper, SQLite `VACUUM`, DNS flush |
| `sysaudit-storage` | Mounts/inodes view, hardlink-deduplicated Treemap, 4-stage SHA-256 duplicate finder, Shredder |
| `sysaudit-guard` | Malware/`dpkg -V`, FIM baseline, offline `Cargo.lock` audit, Quarantine, Privacy Shield, Boot/Services/GameMode |
| `sysaudit-gui` | Native 60 FPS `egui` desktop app, `Ctrl+K` palette, 10 themes, 9 languages, AI assistant |

### Privilege Separation
- All privileged operations run inside **`sysaudit-privd`** via a strict typed `PrivAction` enum whitelist.
- **Zero shell execution** (`sh -c` / `bash -c` forbidden).
- IPC runs over a `0600` Unix domain socket gated by **`SO_PEERCRED`** (caller UID or root only) with a `/proc/<ppid>` watchdog.
- Workspace-level compiler lints enforce `unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `todo = "deny"`, and `unimplemented = "deny"`.

---

## Installation

### Option A — Debian Package (Recommended)

1. Download the latest `.deb` and `.sha256` from [GitHub Releases](https://github.com/Utaku08/sysaudit/releases/latest).
2. Verify the checksum and install:

```bash
sha256sum -c sysaudit_0.9.0_amd64.deb.sha256
sudo apt install ./sysaudit_0.9.0_amd64.deb
```

Launch **SysAudit** from your application menu or run `sysaudit-gui` (CLI audit: `sudo sysaudit-core --profile full --format both`).

### Option B — Build from Source

Requires Rust `>= 1.80` (`edition = "2021"`), `dpkg-deb`, and standard X11/Wayland/OpenGL development headers.

```bash
git clone https://github.com/Utaku08/sysaudit.git
cd sysaudit

# Optional: run full non-regression suite (tests, clippy, 23/23 audit check, packaging validation)
./scripts/selftest.sh

# Build & install the .deb package (recommended)
./packaging/build-deb.sh
sudo apt install ./dist/sysaudit_0.9.0_amd64.deb

# Or install directly to /usr/local (note: /usr/local/bin shadows /usr/bin)
./install.sh
```

---

## Current Limitations & Roadmap toward `v1.0.0`

SysAudit is currently in **active pre-1.0 development (public beta)**. Here are the known boundaries today:

- **Pre-1.0 API & UI Stability**: configuration keys, UI layouts, and report schemas may evolve before `v1.0.0`.
- **Distribution Support**: Debian, Ubuntu, and Linux Mint (`.deb`) are the primary targets. `apt`/`dpkg`-specific checks are gracefully skipped on non-Debian distributions.
- **Architecture**: prebuilt `.deb` release artifacts target `x86_64` (`amd64`) only for now.
- **X11 vs. Wayland**: display probes relying on `xrandr` have reduced detail on pure Wayland sessions.
- **Offline `Cargo.lock` Audit**: uses a bundled advisory subset rather than a live RustSec database sync.
- **SSD / CoW Storage Caveats**: multi-pass shredding and free-space wiping have inherent physical limitations on wear-leveled SSDs and copy-on-write filesystems (Btrfs/ZFS).

### Roadmap to `v1.0.0`
- Parallel JSON-based SATA + NVMe SMART telemetry parsing.
- Cross-module correlation engine for higher-signal diagnostics.
- Ultra-compact LLM export profile for smaller context windows.
- Automated GitHub Actions CI builds, tests, and release artifacts.

---

## License

Licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for full terms.
