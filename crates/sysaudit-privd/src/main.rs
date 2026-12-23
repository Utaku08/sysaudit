use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;
use sysaudit_privd::server::{run_server, ServerConfig};

#[derive(Debug, Parser)]
#[command(
    name = "sysaudit-privd",
    version,
    about = "Helper privilégié SysAudit (socket Unix SO_PEERCRED, actions typées)"
)]
struct Cli {
    /// Chemin du socket Unix IPC (permissions 0600)
    #[arg(long)]
    socket: PathBuf,

    /// UID utilisateur autorisé à se connecter via SO_PEERCRED
    #[arg(long)]
    allowed_uid: u32,

    /// PID du processus parent à surveiller (arrêt automatique si le parent disparaît)
    #[arg(long)]
    parent_pid: Option<u32>,

    /// Quitter automatiquement après une seule requête (mode Sudo par audit)
    #[arg(long, default_value_t = false)]
    one_shot: bool,

    /// Autoriser l'exécution sans root (réservé aux tests unitaires)
    #[arg(long, default_value_t = false)]
    allow_non_root: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cfg = ServerConfig {
        socket_path: cli.socket,
        allowed_uid: cli.allowed_uid,
        parent_pid: cli.parent_pid,
        allow_non_root: cli.allow_non_root,
        one_shot: cli.one_shot,
    };
    match run_server(cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Erreur sysaudit-privd : {}", err);
            ExitCode::from(1)
        }
    }
}
