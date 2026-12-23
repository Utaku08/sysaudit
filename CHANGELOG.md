# Changelog

All notable changes to **SysAudit** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.0] — First Public Beta Release

Initial public open-source release of **SysAudit**, a native pure-Rust Linux forensic audit, cleaner, storage, security, and performance suite.

### Added
- **7-crate pure Rust workspace** (`sysaudit-protocol`, `sysaudit-core`, `sysaudit-privd`, `sysaudit-cleaner`, `sysaudit-storage`, `sysaudit-guard`, `sysaudit-gui`) enforcing `unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `panic = "deny"`.
- **Forensic Audit Engine**: `Quick` (10), `Smart` (18), and `Full` (23) parallel audit modules (`rayon`), shared `AuditContext`, configurable false-positive engine (`false_positives.toml`), `SysHealth` score/grade, `--redact` anonymization, and LLM-ready Markdown / JSON v2 export.
- **System Cleaner**: 90+ built-in cleaning rules + extensible `/etc/sysaudit/cleaner_rules.toml` catalogue, case-insensitive exclusions, APT `.list` / DEB822 `.sources` manager, cancellable Free Space Wiper, SQLite `VACUUM`, and DNS flush.
- **Storage & Deduplication**: `duf`-style mounts/inodes table, hardlink-deduplicated interactive Treemap, 4-stage SHA-256 duplicate finder with persistent SQLite hash cache, broken symlink / 0-byte file scanner, and multi-pass Shredder (1/3/7 passes).
- **Security & Guard**: malware heuristics & `dpkg -V` check, SQLite File Integrity Monitoring (FIM) baseline, offline `Cargo.lock` advisory audit, persistence audit, reversible Quarantine, Linux Privacy Shield, and 1-click Recovery Centre.
- **Performance & Gaming**: boot analyzer (`critical-chain`, sourced recommendations, reversible systemd drop-in delays), virtualized systemd Services table, unified Software Updater, GameMode v2 (CPU governor, EPP, `systemd-inhibit`, thermal cutoff), and `systemd --user` Scheduler.
- **Native `egui` 60 FPS Interface**: virtualized `TableBuilder` views, `Ctrl+K` command palette, 10 GPU gradient themes, typography & contrast controls, 9 languages (`FR/EN/ES/DE/NL/IT/PT/PL/TR`), AEAD `ChaCha20-Poly1305` + `Argon2id` Vault, and 10 AI provider integrations.
- **Privilege Separation**: dedicated `sysaudit-privd` daemon over `0600` Unix socket gated by `SO_PEERCRED` with strict typed `PrivAction` enum whitelist and zero shell execution.
- **Debian Packaging**: `.deb` build script (`packaging/build-deb.sh`) with dynamic version parsing, Polkit policy, `.desktop` entry, and `.sha256` checksum generation.
