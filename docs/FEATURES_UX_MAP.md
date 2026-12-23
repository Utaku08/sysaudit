# SysAudit — Features & UI/UX Cartography (`v15.0.0`)

## 1. Audit Engine: 23 Modules Matrix

Profiles: **Q** = Quick (10), **S** = Smart (18), **F** = Full (23).

| # | `ModuleId` (`as_str`) | Display Name | Profiles | `ctx` | Impl (`sysaudit-core/src/modules/`) | Key Checks |
|---:|---|---|---|---|---|---|
| 1 | `platform` | Plateforme & Matériel | Q, S, F | Yes | `hardware::run_platform_ctx` | `platform_identity`, `platform_uptime` (>45d Warn), `platform_battery` (<75% Warn, <50% Crit) |
| 2 | `boot` | Démarrage & EFI/GRUB | Q, S, F | Yes | `hardware::run_boot_ctx` | `boot_mode`, `secure_boot_*`, `boot_tpm`, `boot_lockdown`, `boot_efi_space`, `boot_kernel_sync`, `boot_duration`, `boot_cmdline` |
| 3 | `cpu` | CPU, Mémoire & Thermique | Q, S, F | Yes | `hardware::run_cpu_ctx` | `cpu_load`, `ram_usage`, `swap_{disk_usage_high,zram_saturated,usage_ok}`, `cpu_thermal`, `cpu_vulnerabilities`, `cpu_thermal_throttle` |
| 4 | `gpu` | GPU & Pilotes Graphiques | Q, S, F | Yes | `hardware::run_gpu_ctx` | `gpu_devices`, `gpu_dri_nodes`, `gpu_vram_vulkan` |
| 5 | `display_drm` | Écrans, DRM & Câblage HDMI/DP | Q, S, F | Yes | `advanced::run_display_drm_ctx` | `display_drm_connectors`, `display_edid_integrity`, `display_xrandr_priority`, `display_refresh_rate`, `display_drm_kernel_errors` |
| 6 | `kernel` | Noyau, Sysctl & PSI | S, F | No | `system::run_kernel` | `kernel_clean`/`kernel_tainted`, `kernel_psi` |
| 7 | `storage` | Stockage, NVMe & SMART | Q, S, F | No | `storage_fs::run_storage` | `storage_inventory`, `smart_health_<dev>`, `nvme_telemetry_<dev>`, `storage_fstrim_timer` |
| 8 | `filesystem` | Systèmes de Fichiers & Montages | S, F | No | `storage_fs::run_filesystem` | `fs_disk_usage` (`df -P -T -h`), `usrmerge_check` |
| 9 | `network` | Réseau, Wi-Fi & Interfaces | Q, S, F | No | `network_sec::run_network` | `network_interfaces`, `network_dns_resolv` |
| 10 | `dns_adguard` | AdGuard Home, DNS & VPN | Q, S, F | Yes | `advanced::run_dns_adguard_ctx` | `adguard_service_health`, `dns_port_53_*`, `dns_vpn_coherence`, `dns_resolution_probe` |
| 11 | `services` | Services Systemd | Q, S, F | No | `system::run_services` | `systemd_failed_units` (`systemctl --failed`) |
| 12 | `security` | Sécurité & Durcissement | S, F | No | `network_sec::run_security` | `security_aslr`, `security_lsm`, `security_sensitive_perms`, `security_lynis_network_sysctl`, `security_lynis_login_cron`, `security_lynis_hardening_index`, `security_sshd_config` |
| 13 | `exposure` | Exposition Réseau, Ports & UFW | S, F | No | `network_sec::run_exposure` | `exposure_ufw`, `listening_port_summary` (`ss -tulnpH`) |
| 14 | `updates_kernel` | Mises à Jour & Cycle Noyau | Q, S, F | Yes | `advanced::run_updates_kernel_ctx` | `updates_apt_pending`, `updates_reboot_required`, `updates_boot_kernels`, `updates_dkms_status`, `updates_flatpak_pending` (skipped in Quick), `updates_firmware_wifi_health` |
| 15 | `packages` | Paquets & Intégrité APT/Flatpak | S, F | No | `software::run_packages` | `packages_dpkg_audit`, `packages_deb_count` |
| 16 | `apps` | Applications & Binaires Utilisateur | F | No | `software::run_apps` | `apps_flatpak`, `apps_snap` |
| 17 | `accounts` | Comptes, Sudoers & Groupes | S, F | No | `network_sec::run_accounts` | `accounts_uid0`, `accounts_empty_passwords`, `accounts_sudoers_nopasswd`, `accounts_privileged_groups` |
| 18 | `clock` | Horloge & NTP | F | No | `system::run_clock` | `clock_ntp_sync` (`timedatectl status`) |
| 19 | `env` | Environnement & Session | F | `session_env` | `system::run_env` | `env_session` (`XDG_*`, `SHELL`, `PATH`) |
| 20 | `overrides` | Surcharges & Configurations Locales | S, F | No | `software::run_overrides` | `overrides_inventory`, `overrides_sysctl_analysis`, `overrides_modprobe_analysis`, `overrides_systemd_dropins`, `overrides_udev_grub` |
| 21 | `peripherals` | Périphériques USB/PCI/Audio | F | Yes | `hardware::run_peripherals_ctx` | `pci_drivers_ok` / `pci_no_driver`, `usb_inventory`, `peripherals_audio`, `peripherals_rfkill` |
| 22 | `boost` | Optimisations & Performance | F | No | `system::run_boost` | `boost_tuning_profile` (governor, swappiness, THP) |
| 23 | `hygiene` | Hygiène, Logs & Journaux | S, F | No | `system::run_hygiene` | `hygiene_journal_usage`, `hygiene_boot_errors`, `hygiene_coredumps` |

---

## 2. Suite Kudu Functional Inventory

### 2.1 Cleaner (`sysaudit-cleaner` + `sysaudit-privd`)
- **Rule Catalog (`rules.rs` + `config/cleaner_rules.toml`):** 97–98 built-in rules (`Browsers` 15, `Apps` 35+1 dynamic Flatpak, `Dev` 24, `Gaming` 10, `System` 6 [3 user + 3 root], `Privacy` 7 opt-in) + 12 external TOML rules. Precedence: `/etc/sysaudit/cleaner_rules.toml` < `./config/cleaner_rules.toml` < `~/.config/sysaudit/cleaner_rules.toml` (dedup by `id`). Supports `file_regex` filename filter and case-insensitive substring exclusions (`KeePass`, `.ssh` default).
- **APT Sources (`apt_sources.rs` + `privd`):** Scans `/etc/apt/sources.list` and `/etc/apt/sources.list.d/*.{list,sources}[.disabled]`, flags HTTP/missing `signed-by`/duplicate URIs; `privd` toggles via `.disabled` rename.
- **Free Space Wiper (`free_space_wiper.rs`):** RAII `TempWipeGuard`, `MIN_RESERVE_BYTES = 512 MiB`, `df -B1 -P` sizing, 1 MiB zero writes with `AtomicBool` cancel.
- **SQLite `VACUUM` (`sqlite_vacuum.rs`):** Discovers Gecko (`~/.mozilla/firefox`, `~/.librewolf`, `~/.thunderbird`), Chromium (`Default` profile), and `history.db` (`>= 100 KiB`); compacts with `800ms` busy timeout.
- **DNS Flush & Residuals (`privd`, `residuals.rs`):** `PrivAction::FlushDnsCache` (`resolvectl flush-caches`, `nscd -i hosts`); `scan_residuals` cross-checks `~/.var/app/*` and `~/.cache/*` against `dpkg-query`, `flatpak list`, and `$PATH`.

### 2.2 Storage (`sysaudit-storage`)
- **Mounts (`mounts.rs`):** `duf`-style real mount & inode table via `df -B1 -T -P` + `df -i -P` (filters 22 virtual FS types, `/dev/loop*`, `/dev/zram*`).
- **Treemap (`analyzer.rs`):** Hardlink-deduped `(dev, ino)` recursive tree + 8 `FileKind` buckets + binary split `TreemapRect` layout (`compute_treemap_layout`) with click-to-zoom.
- **4-Stage Duplicates (`duplicates.rs`):** (1) Size buckets -> (2) Rayon 4 KiB head+tail SHA-256 -> (3) SQLite `hash_cache` (`(dev, inode, mtime_secs, size_bytes)`) -> (4) Full 64 KiB chunked SHA-256. First copy `keep_locked = true`.
- **Large / Empty / Shredder / Snapshots:** `scan_large_and_empty` (large files, old downloads, empty dirs, broken symlinks, 0-byte files); `shred_file` (1–7 passes, `sync_all`, rename obfuscation, unlink); `capture_mount_snapshot` -> `storage_snapshots`.

### 2.3 Guard (`sysaudit-guard` + `privd`)
- **Malware & `dpkg -V` (`malware.rs`):** EICAR SHA-256 (`<=128 B`), executable ELF in `/tmp|/var/tmp|/dev/shm`, 6 script regexes (`<=512 KiB`), plus `dpkg -V` package file integrity check.
- **FIM Baseline (`fim.rs`):** 26 critical system files + `/etc/pam.d/*` + `/etc/sudoers.d/*` hashed via `privd` (`VerifyFileBaseline`) or locally, persisted to SQLite `fim_baselines` and diffed (`sha256`, `mode`, `inode`, `Missing`, `Added`).
- **Cargo.lock Audit (`cargo_audit.rs`):** Offline scan against 14 hardcoded RustSec advisories + duplicate crate versions + `git+` sources (`cargo-audit` presence probe).
- **Persistence, Quarantine, Privacy Shield & Recovery:** `scan_persistence` (7 persistence locations); reversible `0000` user quarantine (`manifest.json`) + root `QuarantineFile`/`RestoreQuarantine`; 5-rule Privacy Shield (3 user files + `apport`/`whoopsie`); SQLite `recovery_log` one-click undo.

### 2.4 Performance (`sysaudit-guard` + `privd`)
- **Startup & Boot Delays (`startup.rs`):** `systemd-analyze time/blame/critical-chain`, `~/.config/autostart/*.desktop` toggle/delay, 11-category boot recommendations, reversible `SetBootDelay` drop-ins (`0755`/`0644`, `TimeoutStartSec` or timer `OnBootSec`).
- **Services & Updater (`services.rs`, `updater.rs`):** `systemctl` union classified into `Critical`/`Caution`/`Safe`; read-only update check (`apt-get -s`, `flatpak`, `fwupdmgr`, `/var/run/reboot-required`) + `privd` `SystemUpdate`.
- **GameMode v2 & Scheduler (`gamemode.rs`, `scheduler.rs`):** `PowerProfilePreset` (`PowerSaver`/`Balanced`/`Performance`), CPU governor + EPP (`SetCpuGovernor`/`SetCpuEpp`), `systemd-inhibit`, 85 °C thermal auto-cutoff, `gamemode.json`; `systemd --user` `sysaudit-scheduled.{service,timer}`.

---

## 3. UI/UX Architecture (`sysaudit-gui`, `egui 0.30`)

- **Viewport & Layout (`main.rs`, `app.rs`):** `1320×860` default (`860×600` min), studio topbar + 232 px left sidebar + bottom status footer + main central panel.
- **Navigation Hierarchy:**
  - **Top Bar:** Coral `"SA"` brand mark + bold `"SysAudit"` title + muted subtitle, inline status pills (`version`, `● LIVE` / running, Sudo state), compact score/CPU metrics, audit profile selector (`Quick`, `Smart`, `Full 23/23`), `Ctrl+K` button, Simple/Advanced toggle, 11-theme selector, 9-language selector (responsive wrap at `860×600`).
  - **9 Sidebar Tabs (3 Groups) + Telemetry Dock:** Uppercase section headers with right-aligned section metrics, custom coral-bordered active nav items with inline per-tab metric badges, and a docked bottom `SYSTEM TELEMETRY` mini-card (live CPU/RAM bars + `OPTIMAL`/`WARN` pill).
  - **Bottom Status Footer:** 1px top hairline separator, left audit/host metadata, right-aligned live status dot (`●`), mode label, and `Ctrl+K` hint.
  - **Bento Dashboard (`render_dashboard`):** Responsive 3-row Bento grid inside `ScrollArea` (`860×600` safe): Row 1 (4-col KPI Hero grid: Health Score, Active Alerts, RAM/Storage pressure, System Status), Row 2 (~65%/35% asymmetric split: dual-series coral/amber `egui_plot` telemetry trend + `donut_ring_chart` severity/load breakdown), Row 3 (3-col Bento cards: horizontal metric bar distribution, top RSS/disk consumers, `semi_radial_gauge` + 2×2 micro-KPI sub-cards), plus below-fold quick export & collapsible deductions table.
    1. *Accueil & Audit:* `Dashboard`, `Audits` (`Modules` / `Faux Positifs` / `Historique`), `AiAssistant`
    2. *Suite Kudu:* `Cleaner` (4 sub-tabs: Nettoyeur / Optimisation / Dépôts APT / Wiper & Reçus), `Storage` (duf bar + 4 sub-tabs: Treemap / Doublons / Gros & Vides / Shredder & Snapshots), `Guard` (4 sub-tabs: Malware & FIM / Persistance & Cargo.lock / Quarantaine / Privacy & Recovery), `Performance` (4 sub-tabs: Démarrage / Services / Mode Jeu v2 / Updater & Planificateur)
    3. *Système & IA:* `Monitoring` (`adv_only=true`; `Télémétrie` / `Terminal IPC`), `Settings`
- **`Ctrl+K` Palette (`palette.rs`):** 49 entries (4 actions, 12 nav shortcuts, 23 `ModuleId`s, 10 `ThemeId`s), multi-token search, `↑/↓/Enter/Esc`.
- **Themes & Accessibility (`themes.rs`, `ui_kit.rs`):** 9 dark themes (`PulseObsidian` studio default + `KuduMidnight`, `AuroraBorealis`, `SunsetGlow`, `DeepOcean`, `NordicForest`, `CyberpunkNeon`, `CarbonGold`, `RubyCrimson`) + 2 light themes (`PureMacLight`, `SoftLavender`). Full studio semantic tokens (`canvas`, `subcard_bg`, `border_hairline`, `border_active`, `accent_{coral,amber,sand}`, `*_pill_bg`), `font_scale` (`0.85..=1.50`), 7 `TextColorMode`s + custom RGB, `high_contrast_borders`. Reusable widgets: `kudu_card`, `kudu_card_sized`, `responsive_card_grid`, `theme_swatch_card`, plus `ui_kit` primitives (`bento_card`, `status_pill`, `kpi_hero_card`, `horizontal_metric_bar`, `donut_ring_chart`, `semi_radial_gauge`).
- **i18n (`i18n.rs`):** 9 languages (`FR`, `EN`, `ES`, `DE`, `NL`, `IT`, `PT`, `PL`, `TR`), `Translations` struct with 80 fields.
- **Settings & LLM (`settings.rs`, `llm.rs`):** `sysaudit-settings.json` resolved via `SYSAUDIT_CONFIG_DIR` -> writable `<exe_dir>` -> `~/.config/sysaudit/` (migrates `settings.toml`, atomic `0600` write). `llm.rs` supports 10 providers (`gemini`, `openai`, `anthropic`, `mistral`, `deepseek`, `xai`, `groq`, `openrouter`, `ollama`, `custom`) via `ureq` (90s timeout) + `AeadVault`.
- **Runtime Concurrency:** 5 `mpsc` channels drained in `update()`; shared `Arc<Mutex<PrivdClient>>`; `TelemetryCollector` 1s `/proc`+`/sys` poll (90-sample ring buffer); repaint cadence `33ms` when busy else `1000ms`.

### Identified UX & Ergonomics Improvement Opportunities
1. **Confirmation modals** before destructive actions (Shredder, Quarantine permanent delete, Duplicate deletion, Free Space Wiper).
2. **Vault Lock + Cloud Redaction Guard** (explicit Lock button + warning before sending non-redacted reports to external LLM providers).
3. **`Ctrl+K` Keyboard Scroll** (`scroll_to_me(None)` on selected row + click-outside dismiss).
4. **Full i18n coverage** across the 4 Kudu modules, `palette.rs`, `themes.rs`, `llm.rs`, and `settings.rs` (~85% currently hardcoded French).
5. **Granular job/busy indicators & responsive wrapping** (`active_jobs` counter instead of single `busy: bool`, `horizontal_wrapped` in Settings/Top Bar for `860×600`, theme-aware semantic colors for light themes).
