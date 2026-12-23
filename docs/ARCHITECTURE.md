# SysAudit — Architecture & Technical Blueprint (`v15.0.0`)

## 1. Workspace Overview & Crate Dependency Graph

- **Workspace:** 7 crates, pure Rust (`edition = "2021"`, `rust-version = "1.80"`, `version = "15.0.0"`, `license = "GPL-3.0-or-later"`).
- **Lints (`Cargo.toml:20-29`):** `unsafe_code = "deny"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`, `clippy::todo = "deny"`, `clippy::unimplemented = "deny"`.
- **Release Profile (`Cargo.toml:53-58`):** `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`.

```mermaid
graph TD
    GUI["sysaudit-gui (bin: sysaudit-gui)"]
    PRIVD["sysaudit-privd (bin: sysaudit-privd)"]
    CLEANER["sysaudit-cleaner (lib)"]
    STORAGE["sysaudit-storage (lib)"]
    GUARD["sysaudit-guard (lib)"]
    CORE["sysaudit-core (bin + lib: sysaudit-core)"]
    PROTO["sysaudit-protocol (lib)"]

    GUI --> PROTO
    GUI --> CORE
    GUI --> PRIVD
    GUI --> CLEANER
    GUI --> STORAGE
    GUI --> GUARD
    PRIVD --> CORE
    PRIVD --> PROTO
    CLEANER --> CORE
    CLEANER --> PROTO
    STORAGE --> CORE
    STORAGE --> PROTO
    GUARD --> CORE
    GUARD --> PROTO
    CORE --> PROTO
```

| Crate | Kind | Workspace & External Dependencies | Responsibility |
| :--- | :--- | :--- | :--- |
| `sysaudit-protocol` | lib | `serde`, `serde_json`, `toml`, `chrono`, `thiserror`, `regex` | JSON v2 schema (`SCHEMA_VERSION = 2`), IPC protocol (`IpcRequest`/`IpcEvent`), 23-module registry (`ModuleId`), `PrivAction` whitelist, `SysHealth` scoring, `FalsePositiveEngine` |
| `sysaudit-core` | lib + bin (`sysaudit-core`) | `sysaudit-protocol`, `serde`, `serde_json`, `chrono`, `thiserror`, `rayon`, `regex`, `clap`, `rusqlite` (`bundled`) | Parallel 23-module audit engine, `AuditContext`, bounded `cmd::run_cmd*`, PII redaction, JSON/MD exporters, SQLite `history.db` (`HistoryStore`) |
| `sysaudit-privd` | lib + bin (`sysaudit-privd`) | `sysaudit-protocol`, `sysaudit-core`, `serde`, `serde_json`, `thiserror`, `clap`, `chacha20poly1305`, `argon2`, `zeroize`, `base64`, `nix` | Root Unix-socket IPC daemon (`SO_PEERCRED`, `0600`, watchdog), `PrivdClient` (`pkexec`/`sudo`), zero-shell `PrivAction` executor, AEAD `AeadVault` |
| `sysaudit-cleaner` | lib | `sysaudit-protocol`, `sysaudit-core`, `serde`, `toml`, `regex`, `thiserror`, `rayon`, `rusqlite`, `walkdir` | 97–98 built-in rules + TOML catalog, parallel cleaner, APT `.list`/`.sources` parser, RAII `free_space_wiper`, SQLite `VACUUM`, residuals detector |
| `sysaudit-storage` | lib | `sysaudit-protocol`, `sysaudit-core`, `serde`, `chrono`, `thiserror`, `rayon`, `sha2`, `walkdir` | `duf`-style mount/inode list, hardlink-deduped Treemap, 4-stage SHA-256 duplicates + SQLite `hash_cache`, large/empty/broken symlinks, 1–7 pass shredder, snapshots |
| `sysaudit-guard` | lib | `sysaudit-protocol`, `sysaudit-core`, `serde`, `serde_json`, `toml`, `chrono`, `rayon`, `regex`, `sha2`, `walkdir` | Malware/`dpkg -V`, FIM baseline, offline `Cargo.lock` RustSec audit, persistence audit, reversible `0000` quarantine, Privacy Shield, startup/services/updater/GameMode v2/scheduler |
| `sysaudit-gui` | bin (`sysaudit-gui`) | All 6 internal crates + `eframe 0.30`, `egui 0.30`, `egui_plot 0.30`, `egui_extras 0.30`, `serde*`, `toml`, `chrono`, `ureq 2.10` | Native 60 FPS GPU UI, `Ctrl+K` palette, 10 themes, 9 languages, `/proc` telemetry, 10-provider LLM assistant, `sysaudit-settings.json` |

---

## 2. File-by-File Module Index (60 `.rs` files)

### 2.1 `crates/sysaudit-protocol/src/` (3 files, 1,000 LOC)
| File | Lines | Role | Key Public Structs / Enums / Functions |
| :--- | ---: | :--- | :--- |
| `lib.rs` | 596 | Shared contracts, 23-module registry, IPC & persistence types | `SCHEMA_VERSION`, `HostClass`, `AuditProfile`, `ElevationPolicy`, `ModuleId` (`ALL`/`QUICK`/`SMART`), `Severity`, `CheckStatus`, `CheckResult`, `ModuleReport`, `CompletenessReport`, `AuditReport`, `SessionEnv`, `ServiceOp`, `PrivAction`, `PrivActionResult`, `CleanupReceipt`, `RecoveryRecord`, `StorageSnapshot`, `FimEntry`, `HashCacheEntry`, `IpcRequest`, `IpcEvent` |
| `fp_engine.rs` | 285 | Built-in + TOML false-positive filtering engine | `FpError`, `FpConfigFile`, `FpRuleSpec`, `FalsePositiveEngine` (`load`, `builtin_rules`, `apply`) |
| `scoring.rs` | 119 | Weighted `SysHealth` 0–100 score & grade calculator | `ScoreDeduction`, `ScoreBreakdown`, `compute_health_score` |

### 2.2 `crates/sysaudit-core/src/` (13 files, 6,568 LOC)
| File | Lines | Role | Key Public Structs / Enums / Functions |
| :--- | ---: | :--- | :--- |
| `lib.rs` | 436 | Orchestrator, Rayon dispatch, redaction, FP + scoring | `AuditOptions`, `resolve_default_fp_config`, `detect_host_class`, `run_audit`, `run_audit_with_events`, `run_audit_with_events_and_cancel`, `redact_report`, re-export `AuditContext` |
| `main.rs` | 196 | CLI binary entrypoint (`sysaudit-core`) | `Cli`, `CliProfile`, `CliFormat`, `main() -> ExitCode` (`0`=ok, `1`=io/err, `2`=bad module, `3`=incomplete) |
| `cmd.rs` | 249 | Direct-`execve` runner, bounded pipe drain, timeout/cancel, sysfs | `CmdOutput`, `run_cmd`, `run_cmd_with_env`, `run_cmd_with_cancel`, `read_trimmed`, `is_root`, `command_exists` |
| `context.rs` | 145 | Shared `OnceLock` command/file caches + cancel token | `AuditContext` (`new`, `is_cancelled`, `cancel_flag`, `run_cmd*`, `lspci_nnk`, `kernel_journal`, `proc_swaps`, `resolv_conf`, `kernel_release`, `proc_mounts`) |
| `exporter.rs` | 226 | JSON v2 pretty & LLM-oriented Markdown exporters | `to_json_pretty`, `to_markdown` (`MAX_MD_EVIDENCE_LINES = 50`) |
| `history.rs` | 769 | SQLite store (6 tables) & `SUDO_UID`/`PKEXEC_UID` chown | `HistoryError`, `HistoryEntry`, `HistoryStore` (16 methods), `restore_sudo_owner` |
| `modules/mod.rs` | 152 | 23-module dispatcher & `ModuleBuilder` | `ModuleBuilder`, `run_module_with_ctx`, `run_module` |
| `modules/hardware.rs` | 1,535 | `platform`, `boot`, `cpu`, `gpu`, `peripherals` | `SwapStats`, `parse_proc_swaps`, `parse_efivar_secure_boot`, `parse_bracketed_option`, `compute_battery_health_pct`, `compare_kernel_versions`, `classify_cpu_vulnerabilities`, `extract_pci_class_hex`, `is_driverless_pci_class_benign`, `run_{platform,boot,cpu,gpu,peripherals}_ctx` |
| `modules/system.rs` | 309 | `kernel`, `clock`, `env`, `services`, `boost`, `hygiene` | `run_kernel`, `run_clock`, `run_env`, `run_services`, `run_boost`, `run_hygiene` |
| `modules/storage_fs.rs` | 290 | `storage`, `filesystem` | `run_storage`, `run_filesystem` |
| `modules/network_sec.rs` | 622 | `network`, `security`, `exposure`, `accounts` | `run_network`, `run_security`, `run_exposure`, `run_accounts` |
| `modules/software.rs` | 665 | `packages`, `apps`, `overrides` (sysctl/modprobe/systemd/udev/GRUB) | `run_packages`, `run_apps`, `run_overrides` |
| `modules/advanced.rs` | 997 | `display_drm`, `dns_adguard`, `updates_kernel` | `DisplayRefreshInfo`, `analyze_xrandr_refresh_rates`, `run_display_drm_ctx`, `run_dns_adguard_ctx`, `run_updates_kernel_ctx` |

### 2.3 `crates/sysaudit-privd/src/` (6 files, 2,058 LOC)
| File | Lines | Role | Key Public Structs / Enums / Functions |
| :--- | ---: | :--- | :--- |
| `lib.rs` | 4 | Crate root exports | `pub mod {actions, client, server, vault}` |
| `main.rs` | 50 | Privileged daemon binary (`sysaudit-privd`) | `Cli` (`--socket`, `--allowed-uid`, `--parent-pid`, `--one-shot`, `--allow-non-root`), `main() -> ExitCode` |
| `actions.rs` | 1,145 | Zero-shell `PrivAction` whitelist executor | `execute_priv_action` |
| `client.rs` | 359 | Unprivileged IPC client & `pkexec`/`sudo` launcher | `ClientError`, `PrivdClient` (`new`, `with_socket`, `is_session_alive`, `ensure_elevated_session`, `run_audit_streaming`, `run_priv_action`, `shutdown_daemon`) |
| `server.rs` | 314 | Unix socket server (`SO_PEERCRED`, `0600`, watchdog) | `ServerError`, `ServerConfig`, `run_server` |
| `vault.rs` | 186 | AEAD secret store (Argon2id + ChaCha20-Poly1305) | `VAULT_VERSION`, `VaultError`, `VaultSecrets`, `AeadVault` (`default_path`, `save`, `load`) |

### 2.4 `crates/sysaudit-cleaner/src/` (7 files, 1,988 LOC)
| File | Lines | Role | Key Public Structs / Enums / Functions |
| :--- | ---: | :--- | :--- |
| `lib.rs` | 23 | Crate root + byte formatter | `pub mod {apt_sources, free_space_wiper, residuals, rules, scanner, sqlite_vacuum}`, `format_bytes` |
| `rules.rs` | 663 | 97–98 built-in rules + TOML loader/merger + exclusions | `CleanerCategory`, `RuleActionKind`, `CleanupRule`, `build_linux_rules`, `build_all_rules_with_toml`, `default_toml_rule_paths`, `load_toml_rules_from_file`, `merge_rules_with_toml_files`, `matches_exclusion_text`, `is_excluded`, `is_rule_excluded` |
| `scanner.rs` | 396 | Parallel rule scanner, user cleaner, `PrivAction` builder | `ScannedRule`, `CleanerScanResult`, `UserCleanReport`, `scan_all`, `clean_user_rules`, `build_priv_actions` |
| `apt_sources.rs` | 344 | `.list` & DEB822 `.sources` parser/diagnostics | `AptSourceFormat`, `AptSourceEntry`, `AptSourcesReport`, `parse_legacy_list`, `parse_deb822_sources`, `scan_apt_sources`, `scan_apt_sources_in_dir` |
| `free_space_wiper.rs` | 181 | RAII zero-fill wiper (512 MiB reserve, cancel) | `MIN_RESERVE_BYTES`, `WipeError`, `WipeReport`, `is_wipe_dir_allowed`, `available_bytes_on`, `compute_safe_wipe_bytes`, `wipe_free_space` |
| `residuals.rs` | 194 | Orphaned `~/.var/app/*` & `~/.cache/*` heuristic scan | `ResidualEntry`, `scan_residuals` |
| `sqlite_vacuum.rs` | 187 | Browser & `history.db` SQLite `VACUUM` runner | `SqliteTarget`, `VacuumReport`, `discover_sqlite_databases`, `vacuum_databases` |

### 2.5 `crates/sysaudit-storage/src/` (7 files, 1,347 LOC)
| File | Lines | Role | Key Public Structs / Enums / Functions |
| :--- | ---: | :--- | :--- |
| `lib.rs` | 8 | Crate root + canonical `format_bytes` re-export | `pub mod {analyzer, duplicates, large_empty, mounts, shredder, snapshots}`, `format_bytes` |
| `mounts.rs` | 250 | `duf`-style local mounts & inodes (`df -l` + `/proc/self/mountinfo`) | `MountInfo`, `parse_mountinfo_map`, `parse_df_inodes_output`, `parse_df_mounts`, `list_real_mounts` |
| `analyzer.rs` | 450 | Recursive analyzer + `(dev, ino)` dedup + `blocks * 512` + Treemap | `FileKind`, `DirNode`, `KindStats`, `DiskAnalysis`, `TreemapRect`, `analyze_directory`, `analyze_directory_with_cancel`, `analyze_directory_with_options`, `compute_treemap_layout` |
| `duplicates.rs` | 600 | 4-stage SHA-256 duplicates + SQLite `hash_cache` (`nsec`/`ctime`) | `DuplicateFile`, `DuplicateGroup`, `DuplicateScanResult`, `DuplicateDeleteReport`, `scan_duplicates`, `scan_duplicates_with_cancel`, `scan_duplicates_with_db`, `scan_duplicates_with_db_and_cancel`, `delete_selected_duplicates` |
| `large_empty.rs` | 260 | Large files, old downloads, empty dirs, broken symlinks, 0-byte | `LargeFileEntry`, `EmptyDirEntry`, `BrokenSymlinkEntry`, `ZeroByteFileEntry`, `LargeEmptyReport`, `scan_large_and_empty`, `scan_large_and_empty_with_cancel` |
| `shredder.rs` | 350 | Multi-pass CSPRNG shredder (`1..=7` passes, `O_NOFOLLOW`, CoW/SSD caveats) | `ShredError`, `ShredReport`, `is_shred_path_allowed`, `detect_shred_caveats`, `shred_file`, `shred_file_detailed` |
| `snapshots.rs` | 110 | Mount usage snapshot writer (`storage_snapshots`, ms + seq IDs) | `capture_mount_snapshot` |

### 2.6 `crates/sysaudit-guard/src/` (12 files, 3,471 LOC)
| File | Lines | Role | Key Public Structs / Enums / Functions |
| :--- | ---: | :--- | :--- |
| `lib.rs` | 11 | Crate root exports | `pub mod {cargo_audit, fim, gamemode, malware, persistence, privacy, quarantine, scheduler, services, startup, updater}` |
| `cargo_audit.rs` | ~470 | Offline `Cargo.lock` scanner (SemVer pre-release + multi-branch RustSec advisories + dupes) | `AdvisorySeverity`, `CargoAdvisoryHit`, `DuplicateCrateVersion`, `CargoLockReport`, `CargoAuditSummary`, `SemVer`, `parse_semver`, `parse_semver_triple`, `audit_cargo_lock_file`, `discover_and_audit_cargo_locks` |
| `fim.rs` | ~385 | File Integrity Monitoring baseline & SQLite diff (`O_NOFOLLOW` + `fstat`) | `FimChangeKind`, `FimDiffItem`, `FimVerifyReport`, `FimSnapshotResult`, `default_fim_paths`, `snapshot_paths_local_detailed`, `snapshot_paths_local`, `parse_privd_fim_entries`, `save_baseline`, `load_baseline`, `compare_baseline_with_unreadable`, `compare_baseline` |
| `gamemode.rs` | ~430 | GameMode v2 state, driver-aware presets, sysfs `Option` readers, verified `systemd-inhibit` | `OPTIONAL_GAMEMODE_SERVICES`, `DEFAULT_THERMAL_CUTOFF_C`, `InhibitorMetadata`, `PowerProfilePreset`, `GameModePersisted`, `default_state_path`, `read_current_governor`, `read_available_governors`, `dominant_epp_from_samples`, `read_dominant_epp`, `read_available_epps`, `read_ac_power_online`, `should_trigger_thermal_cutoff`, `start_screen_inhibitor_with_meta`, `start_screen_inhibitor`, `stop_screen_inhibitor_verified`, `stop_screen_inhibitor`, `load_gamemode_state`, `save_gamemode_state` |
| `malware.rs` | ~440 | EICAR/ELF/script heuristics + `dpkg -V` fixed-column integrity | `EICAR_SHA256`, `ThreatLevel`, `MalwareFinding`, `MalwareScanResult`, `DpkgIntegrityFinding`, `sha256_file`, `default_quick_scan_roots`, `scan_paths`, `parse_dpkg_verify_output`, `check_dpkg_integrity` |
| `persistence.rs` | ~440 | Read-only Linux persistence vectors auditor (systemd drop-ins/symlinks, cron, profiles) | `PersistenceRisk`, `PersistenceEntry`, `extract_systemd_exec_commands`, `scan_persistence` |
| `privacy.rs` | ~360 | 5-rule Privacy Shield (section-aware INI, `is-enabled`, `service_unit`) + Recovery logging | `PrivacyRuleState`, `telemetry_env_path`, `read_ini_section_key`, `upsert_ini_section_key`, `audit_privacy_shield`, `toggle_user_privacy_rule`, `toggle_user_privacy_rule_in_home` |
| `quarantine.rs` | ~360 | User quarantine (`0000` + atomic `manifest.json` + `original_mode` + Recovery) | `QuarantineItem`, `default_quarantine_dir`, `list_quarantined`, `quarantine_user_file`, `restore_quarantined_item`, `delete_quarantined_item_with_db`, `delete_quarantined_item` |
| `scheduler.rs` | ~320 | `systemd --user` timer/service scheduler (canonical binary, `RandomizedDelaySec`) | `ScheduleFrequency`, `ScheduleConfig`, `render_service_unit`, `render_timer_unit`, `parse_schedule_delay_min`, `inspect_schedule`, `apply_schedule`, `remove_schedule` |
| `services.rs` | ~225 | Systemd unit inventory (`@` instances, `not-found` filter) & 3-tier risk classification | `ServiceRisk`, `ServiceEntry`, `classify_service_risk`, `parse_systemd_services_output`, `list_systemd_services` |
| `startup.rs` | ~920 | `systemd-analyze` boot profiler (batched `show`, sorted drop-ins, INI section edit), autostart | `BootBlameEntry`, `StartupApp`, `RecommendationKind`, `BootRecommendation`, `StartupReport`, `parse_systemd_duration_ms`, `parse_delay_dropin_value`, `parse_batched_systemctl_show`, `upsert_ini_section_keys`, `scan_startup`, `build_boot_recommendations`, `set_autostart_enabled`, `set_autostart_delay` |
| `updater.rs` | ~240 | Read-only pending updates (APT `--with-new-pkgs`/Flatpak/`fwupdmgr --json`/reboot) | `UpdateSource`, `PendingUpdate`, `UpdaterScanResult`, `parse_apt_sim_output`, `parse_fwupdmgr_json`, `scan_pending_updates` |

### 2.7 `crates/sysaudit-gui/src/` (13 files, ~11,200 LOC)
| File | Lines | Role | Key Public Structs / Enums / Functions |
| :--- | ---: | :--- | :--- |
| `main.rs` | 33 | `eframe::run_native` entrypoint (`1320×860`, min `860×600`) | `main()` |
| `app.rs` | 2,290 | `SysAuditApp` (`eframe::App::update`), top bar, sidebar, Dashboard, Audits, Monitoring, AI, Settings | `SysAuditApp`, `ActiveTab`, `AuditSubTab`, `MonitoringSubTab`, `SeverityFilter`, `WorkerMsg`, `DiffSummary`, `check_matches_filter`, `check_priority_rank` |
| `cleaner_ui.rs` | 1,212 | Cleaner UI (4 sub-tabs) | `CleanerSubTab`, `CleanerWorkerMsg`, `CleanerState` |
| `guard_ui.rs` | 1,263 | Guard UI (4 sub-tabs) | `GuardSubTab`, `GuardWorkerMsg`, `GuardState` |
| `perf_ui.rs` | 1,500 | Performance UI (4 sub-tabs, `Drop` inhibitor cleanup) | `PerfSubTab`, `ServiceRiskFilter`, `PerfWorkerMsg`, `PerfState` |
| `storage_ui.rs` | 1,030 | Storage UI (mounts + 4 sub-tabs + custom Treemap painter) | `StorageSubTab`, `StorageWorkerMsg`, `StorageState` |
| `themes.rs` | ~860 | 11 themes (`PulseObsidian` dark-first default + 10 legacy), WCAG `>=4.5:1` semantic & pill tokens, 7 text color modes, `egui 0.30` helpers | `ThemeId`, `ThemeSpec` (`canvas`/`subcard_bg`/`border_hairline`/`border_active`/`accent_*`/`ok`/`warn`/`err`/`info`/`*_pill_bg`), `TextColorMode`, `relative_luminance`, `contrast_ratio`, `ensure_min_contrast`, `resolve_theme_spec`, `apply_theme_and_visibility`, `paint_{vertical,horizontal}_gradient`, `kudu_card_sized`, `kudu_card`, `responsive_card_grid`, `theme_swatch_card` |
| `ui_kit.rs` | ~458 | Reusable studio `egui 0.30` UI primitives & `Painter` vector charts | `DonutSlice`, `bento_card`, `status_pill`, `kpi_hero_card`, `horizontal_metric_bar`, `donut_ring_chart`, `semi_radial_gauge` |
| `i18n.rs` | 913 | 9-language static dictionary (80 fields/language) | `Language`, `Translations` |
| `palette.rs` | 395 | `Ctrl+K` modal palette (~49 entries, per-lang cache, `scroll_to_me`, click-outside close) | `PaletteCommand`, `PaletteEntry`, `CommandPaletteState` (`ensure_cached_entries`) |
| `settings.rs` | 440 | XDG-default / opt-in `.portable` `sysaudit-settings.json`, `0600` atomic write, TOML migration, dialogs | `SETTINGS_FILENAME`, `PORTABLE_MARKER_FILENAME`, `ConfigStorageMode`, `ConfigLocation`, `ExportFormat`, `GuiSettings`, `resolve_config_location`, `pick_directory_native`, `pick_toml_file_native`, `open_directory_native` |
| `telemetry.rs` | ~498 | Background `/proc` & `/sys` collector (`MAX_SAMPLES = 90`, gated Top 10 RSS) + plot/stat helpers | `ProcessEntry`, `TelemetrySnapshot`, `TelemetryCollector` (`set_collect_processes`, `drain_updates`, `stop`, `cpu_plot_points`, `ram_plot_points`, `avg_cpu_pct`, `peak_cpu_pct`, `avg_ram_pct`, `top_consumers`, `health_load_score`) |
| `llm.rs` | 440 | `ureq 2.10` sync HTTP client (10 providers, 90s timeout, endpoint/model guards) | `AnalysisMode`, `ProviderSpec`, `PROVIDERS`, `find_provider`, `default_model_for`, `normalize_deprecated_model`, `provider_supports_custom_endpoint`, `resolve_endpoint`, `is_local_provider`, `validate_gemini_model`, `send_report_to_llm` |

---

## 3. Execution & Data-Flow Maps

### 3.1 Audit Engine Pipeline (`sysaudit-core`)
1. **Profile resolution (`AuditProfile::resolve_modules`):** `Quick` (10 modules, `fast_mode=true`), `Smart` (18), `Full` (23), or deduplicated `Custom(Vec<ModuleId>)`.
2. **Context & Host Class (`lib.rs`, `context.rs`):** `detect_host_class()` classifies `Container` / `Laptop` / `Server` / `Desktop`. `AuditContext` initializes `cancel: Arc<AtomicBool>` and 6 `OnceLock` caches (`lspci_nnk`, `kernel_journal`, `proc_swaps`, `resolv_conf`, `kernel_release`, `proc_mounts`). Note: 15/23 modules currently call `cmd::run_cmd` directly instead of `ctx.run_cmd`.
3. **Command execution (`cmd.rs`):** `Command::new(program)` with forced `LC_ALL=C`, `LANG=C`, `LANGUAGE=C`, `LC_MESSAGES=C`; `stdin(null)`, `stdout/stderr(piped)` drained concurrently by 2 bounded reader threads (`MAX_CAPTURE_BYTES = 8 MiB`); 10ms poll against `timeout_secs.max(1)` & `cancel`; `terminate_gracefully` (`kill -TERM` + 250ms + `SIGKILL`).
4. **Parallel Dispatch:** Rayon `expected.par_iter().enumerate().map(...)` emits `IpcEvent::ModuleStarted` / `ModuleFinished`; results sorted deterministically by index.
5. **False Positives & Redaction:** `FalsePositiveEngine::load()` merges 5 builtin rules (`fp-zram-high-usage`, `fp-kernel-taint-benign`, `fp-usrmerge-symlink`, `fp-pci-bridge-no-driver`, `fp-lan-service-ufw-filtered`) with TOML (`/etc/sysaudit/false_positives.toml` or `./config/false_positives.toml`). If `redact == true`, `redact_reports()` masks `hostname` -> `"REDACTED-HOST"`, MACs, UUIDs, IPv4, IPv6, `/home/<user>`, and username (`SUDO_USER`/`USER`).
6. **Scoring & Completeness (`scoring.rs`, `lib.rs`):** `compute_health_score` starts at `100`, skips `FalsePositive`/`Skipped`, deducts `4` per `Warn` and `12` per `Crit` (`16` for `Server` `Security`/`Exposure` `Crit`), maps to grade `A+` (`90..=100`), `A` (`80..=89`), `B` (`70..=79`), `C` (`55..=69`), `D` (`40..=54`), `F` (`<40`). `CompletenessReport` verifies `missing_modules.is_empty()`.
7. **Export (`exporter.rs`):** `to_json_pretty` (full JSON v2) and `to_markdown` (priority active `CRIT`/`WARN` synthesis, FP justification section, `SysHealth` deduction table, per-module dump capped at `50` evidence lines/check).

### 3.2 Privileged IPC (`PrivdClient` <-> `sysaudit-privd`) & AEAD Vault
```
GUI Worker ──(UnixStream, $XDG_RUNTIME_DIR/sysaudit-privd-<uid>-<pid>.sock, 0600)──> sysaudit-privd (euid=0)
   │ 1. Ensure alive (Ping/Pong) else spawn pkexec/sudo sysaudit-privd --socket ... --allowed-uid <uid> --parent-pid <pid> [--one-shot]
   │ 2. Kernel SO_PEERCRED check: peer_uid == allowed_uid || peer_uid == 0
   │ 3. Watchdog thread: polls /proc/<ppid> every 800ms -> shuts down & unlinks socket if parent dies
   │ 4. JSON-Lines IpcRequest -> streaming IpcEvent
```
- **IPC Requests:** `Ping`, `RunAudit { profile, redact, fp_config_path, session_env }`, `RunPrivAction { action }`, `CancelAudit`, `Shutdown`.
- **`SessionEnv`:** Forwards `DISPLAY`, `XAUTHORITY`, `WAYLAND_DISPLAY`, `XDG_SESSION_TYPE`, `XDG_CURRENT_DESKTOP`, `SHELL`, `USER` (otherwise purged by `pkexec`).
- **14 Whitelisted `PrivAction` Variants (`sysaudit-protocol/src/lib.rs:407-468`, zero shell):**
  1. `CleanPaths { paths, dry_run }` (lexical `is_safe_clean_target` check)
  2. `AptClean { autoremove }` (`apt-get clean`, optional `autoremove --purge`)
  3. `JournalVacuum { max_size_mb }` (`journalctl --vacuum-size=<20..2048>M`)
  4. `PurgeCoredumps` (files in `/var/lib/systemd/coredump`)
  5. `FlushDnsCache` (`resolvectl flush-caches`, `nscd -i hosts`)
  6. `ServiceControl { unit, op }` (`systemctl <start|stop|restart|enable|disable> <unit>`)
  7. `SystemUpdate { apt, flatpak, fwupd }` (`apt-get update && upgrade`, `flatpak update`, `fwupdmgr refresh`)
  8. `SetCpuGovernor { governor }` (whitelist: `performance|powersave|schedutil|ondemand|conservative`)
  9. `QuarantineFile { source, quarantine_dir }` (`rename` / copy+unlink -> `0000`)
  10. `RestoreQuarantine { quarantined, original }` (`0600` -> `rename` / copy+unlink)
  11. `SetBootDelay { unit, delay_secs }` (`0..=600`, `90-sysaudit-delay.conf` drop-in `0755`/`0644`, blocks 13 critical prefixes)
  12. `SetCpuEpp { epp }` (whitelist: `performance|balance_performance|balance_power|power|default`)
  13. `ToggleAptSource { file_path, enabled }` (renames `.list`/`.sources` <-> `.disabled` in `/etc/apt/sources.list.d/`)
  14. `VerifyFileBaseline { paths }` (`sha256sum` + `symlink_metadata`, max 2000 paths -> `FimEntry` JSON lines)
- **AEAD Vault (`vault.rs`):** Path `$XDG_CONFIG_HOME/sysaudit/vault.v2.json` (else `~/.config/sysaudit/vault.v2.json`, fallback `/tmp/sysaudit-vault.v2.json`). KDF: Argon2id (`v0x13`, `19456 KiB`, `2` iterations, `1` lane, 16-byte random salt -> 32-byte `Zeroizing` key). Cipher: `ChaCha20Poly1305` (12-byte random nonce). Atomic write via `.tmp` -> `chmod 0600` -> `rename`.

### 3.3 SQLite Persistence (`history.db`)
- **Path Resolution (`history.rs:72-89`):** `$XDG_DATA_HOME/sysaudit/history.db` -> `/home/$SUDO_USER/.local/share/sysaudit/history.db` -> `$HOME/.local/share/sysaudit/history.db` -> `/tmp/sysaudit-history.db`.
- **Pragmas:** `journal_mode = DELETE`, `synchronous = NORMAL` (currently missing `busy_timeout`).
- **Owner Recovery:** `restore_sudo_owner` reads `SUDO_UID` or `PKEXEC_UID` + `SUDO_GID` (fallback `uid`) and calls `fs::chown` on `db_path.parent()`, `db_path`, and `-wal`/`-shm`/`-journal` siblings after every write.
- **6 Tables:**
  - `audit_runs` (`id`, `report_id UNIQUE`, `generated_at`, `hostname`, `profile`, `score`, `grade`, `crit_count`, `warn_count`, `fp_excluded`, `max_temp_c`, `total_duration_ms`, `is_complete`, `json_payload`)
  - `cleanup_receipts` (`id`, `receipt_id UNIQUE`, `created_at`, `categories_json`, `items_deleted`, `bytes_freed`, `duration_ms`, `dry_run`, `notes`)
  - `recovery_log` (`id`, `record_id UNIQUE`, `created_at`, `domain`, `target`, `previous_state`, `new_state`, `reversible`, `restored DEFAULT 0`)
  - `storage_snapshots` (`id`, `snapshot_id UNIQUE`, `created_at`, `mount_point`, `total_bytes`, `used_bytes`, `avail_bytes`, `top_dirs_json`)
  - `fim_baselines` (`id`, `file_path UNIQUE`, `sha256`, `inode`, `mode`, `size_bytes`, `recorded_at`)
  - `hash_cache` (`dev`, `inode`, `mtime_secs`, `size_bytes`, `sha256`, `PRIMARY KEY (dev, inode)`)

### 3.4 Packaging & Deployment Chain (`sysaudit-gui`)
```
Cargo workspace (release) ──> packaging/build-deb.sh (umask 0022, dpkg-deb --root-owner-group)
                                └──> dist/sysaudit_<ver>_<arch>.deb
                                       ├── /usr/bin/sysaudit-core, /usr/bin/sysaudit-privd, /usr/bin/sysaudit-gui
                                       ├── /usr/bin/sysaudit -> sysaudit-gui
                                       ├── /etc/sysaudit/{false_positives.toml,settings.json,cleaner_rules.toml} (DEBIAN/conffiles)
                                       ├── /usr/share/polkit-1/actions/org.sysaudit.privd.policy (actions: .usr & .local)
                                       ├── /usr/share/applications/sysaudit.desktop (Exec=sysaudit-gui, Icon=sysaudit)
                                       └── /usr/share/icons/hicolor/scalable/apps/sysaudit.svg
```
- **Live Host State:** `/usr/bin/sysaudit-{gui,core,privd}` + `/usr/bin/sysaudit -> sysaudit-gui`, `/usr/share/applications/sysaudit.desktop` (`Exec=sysaudit-gui`), and `/usr/share/polkit-1/actions/org.sysaudit.privd.policy` are active. `/usr/local/bin/` holds legacy backups (`sysaudit.bak`, `sysaudit-launcher`, `sysaudit.v9.6.1.bak`).
- **Sync Rule:** Rebuild & reinstall via `./packaging/build-deb.sh && sudo apt install --reinstall ./dist/sysaudit_<ver>_<arch>.deb`. Avoid bare `./install.sh` (`PREFIX=/usr/local` shadows `/usr/bin/sysaudit-gui`).
