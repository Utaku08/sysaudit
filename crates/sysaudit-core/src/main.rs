use clap::{Parser, ValueEnum};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use sysaudit_core::history::{create_dir_all_and_chown_new, restore_sudo_owner, HistoryStore};
use sysaudit_core::{exporter, run_audit, AuditOptions};
use sysaudit_protocol::{AuditProfile, ModuleId, SessionEnv};

fn write_file_atomic(path: &Path, content: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "chemin sans parent"))?;
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("report");
    let tmp_path = parent.join(format!(".{}.{}.tmp", fname, std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(0x20000)
        .open(&tmp_path)?;
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

#[derive(Debug, Clone, ValueEnum)]
enum CliProfile {
    Quick,
    Smart,
    Full,
}

#[derive(Debug, Clone, ValueEnum)]
enum CliFormat {
    Json,
    Md,
    Both,
}

#[derive(Debug, Parser)]
#[command(name = "sysaudit-core", version, about = "Moteur forensique SysAudit (100% Rust, lecture seule)")]
struct Cli {
    /// Profil d'audit : quick (10), smart (18), full (23)
    #[arg(short, long, value_enum, default_value_t = CliProfile::Smart)]
    profile: CliProfile,

    /// Liste explicite de modules séparés par des virgules (remplace --profile)
    #[arg(long)]
    modules: Option<String>,

    /// Format de sortie
    #[arg(short, long, value_enum, default_value_t = CliFormat::Both)]
    format: CliFormat,

    /// Dossier de sortie des rapports (sinon stdout)
    #[arg(short, long)]
    out_dir: Option<PathBuf>,

    /// Fichier TOML personnalisé de règles anti-faux positifs
    #[arg(long)]
    fp_config: Option<PathBuf>,

    /// Anonymiser hostname, IP et adresses MAC
    #[arg(long, default_value_t = false)]
    redact: bool,

    /// Chemin personnalisé de la base SQLite d'historique
    #[arg(long)]
    history_db: Option<PathBuf>,

    /// Ne pas enregistrer cet audit dans l'historique SQLite
    #[arg(long, default_value_t = false)]
    no_history: bool,

    /// Afficher les N derniers audits enregistrés dans SQLite puis quitter
    #[arg(long)]
    show_history: Option<usize>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let db_path = cli.history_db.clone().unwrap_or_else(HistoryStore::default_path);

    if let Some(limit) = cli.show_history {
        match HistoryStore::open_readonly(&db_path).and_then(|s| s.recent(limit)) {
            Ok(entries) => {
                println!("Historique SQLite ({}) :", db_path.display());
                for e in entries {
                    println!(
                        "  {} | {} | {:6} | Score {:3}/100 ({:2}) | CRIT:{} WARN:{} FP:{} | {:.1}°C | {}ms",
                        e.generated_at,
                        e.hostname,
                        e.profile,
                        e.score,
                        e.grade,
                        e.crit_count,
                        e.warn_count,
                        e.fp_excluded,
                        e.max_temp_c,
                        e.total_duration_ms
                    );
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("Erreur lecture historique : {}", e);
                return ExitCode::FAILURE;
            }
        }
    }

    let profile = if let Some(ref raw_list) = cli.modules {
        let mut parsed = Vec::new();
        for token in raw_list.split(',') {
            if let Some(m) = ModuleId::from_str_id(token) {
                parsed.push(m);
            } else {
                eprintln!("Erreur : module inconnu '{}'", token.trim());
                return ExitCode::from(2);
            }
        }
        AuditProfile::Custom(parsed)
    } else {
        match cli.profile {
            CliProfile::Quick => AuditProfile::Quick,
            CliProfile::Smart => AuditProfile::Smart,
            CliProfile::Full => AuditProfile::Full,
        }
    };

    let report = run_audit(&AuditOptions {
        profile,
        redact: cli.redact,
        fp_config_path: cli.fp_config.as_deref(),
        session_env: Some(SessionEnv::from_current_env()),
    });

    if !cli.no_history {
        match HistoryStore::open(&db_path) {
            Ok(store) => {
                let prev = store
                    .previous_score(&report.hostname, &report.report_id)
                    .ok()
                    .flatten();
                if let Err(e) = store.record(&report) {
                    eprintln!("Avertissement historique SQLite : {}", e);
                } else if let Some(old_score) = prev {
                    let delta = i16::from(report.health.score) - i16::from(old_score);
                    eprintln!(
                        "Historique SQLite mis à jour ({}) | Delta score : {:+}",
                        db_path.display(),
                        delta
                    );
                }
            }
            Err(e) => eprintln!("Avertissement ouverture SQLite : {}", e),
        }
    }

    let json_text = match exporter::to_json_pretty(&report) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("Erreur sérialisation JSON : {}", e);
            return ExitCode::FAILURE;
        }
    };
    let md_text = exporter::to_markdown(&report);

    if let Some(ref dir) = cli.out_dir {
        if let Err(e) = create_dir_all_and_chown_new(dir) {
            eprintln!("Erreur création dossier {:?} : {}", dir, e);
            return ExitCode::FAILURE;
        }
        if matches!(cli.format, CliFormat::Json | CliFormat::Both) {
            let p = dir.join(format!("{}.json", report.report_id));
            if let Err(e) = write_file_atomic(&p, &json_text) {
                eprintln!("Erreur écriture {:?} : {}", p, e);
                return ExitCode::FAILURE;
            }
            restore_sudo_owner(&p);
            println!("JSON écrit : {}", p.display());
        }
        if matches!(cli.format, CliFormat::Md | CliFormat::Both) {
            let p = dir.join(format!("{}.md", report.report_id));
            if let Err(e) = write_file_atomic(&p, &md_text) {
                eprintln!("Erreur écriture {:?} : {}", p, e);
                return ExitCode::FAILURE;
            }
            restore_sudo_owner(&p);
            println!("Markdown écrit : {}", p.display());
        }
    } else {
        match cli.format {
            CliFormat::Json => println!("{}", json_text),
            CliFormat::Md => println!("{}", md_text),
            CliFormat::Both => {
                println!("{}", md_text);
                println!("\n---\n```json\n{}\n```", json_text);
            }
        }
    }

    if !report.completeness.is_complete {
        eprintln!(
            "Avertissement : audit incomplet ({} module(s) manquant(s))",
            report.completeness.missing_modules.len()
        );
        return ExitCode::from(3);
    }

    ExitCode::SUCCESS
}
