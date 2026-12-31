use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "net-anomaly-sentinel",
    version,
    about = "Read-only log anomaly scanner"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    Tui {
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 5)]
        threshold: usize,
        #[arg(long, default_value_t = 60)]
        window_sec: u64,
        #[arg(long, default_value_t = 1_048_576)]
        max_bytes: u64,
        #[arg(long, default_value_t = 2)]
        interval_sec: u64,
    },
    ScanLog {
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 5)]
        threshold: usize,
        #[arg(long, default_value_t = 60)]
        window_sec: u64,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = 1_048_576)]
        max_bytes: u64,
    },
    WatchLog {
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 2)]
        interval_sec: u64,
        #[arg(long, default_value_t = 5)]
        threshold: usize,
        #[arg(long, default_value_t = 60)]
        window_sec: u64,
        #[arg(long, default_value_t = 1_048_576)]
        max_bytes: u64,
        #[arg(long, default_value_t = 0)]
        iterations: u64,
    },
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::Tui {
            path,
            threshold,
            window_sec,
            max_bytes,
            interval_sec,
        }) => run_tui(path, threshold, window_sec, max_bytes, interval_sec),
        Some(Commands::ScanLog {
            path,
            threshold,
            window_sec,
            json,
            max_bytes,
        }) => {
            let path = path.unwrap_or_else(|| PathBuf::from("/var/log/messages"));
            match net_anomaly_sentinel::scan_log(&path, threshold, window_sec, max_bytes) {
                Ok(findings) => {
                    if json {
                        match net_anomaly_sentinel::notifier::json(&findings) {
                            Ok(output) => println!("{output}"),
                            Err(error) => {
                                eprintln!("could not encode JSON: {error}");
                                std::process::exit(1);
                            }
                        }
                    } else {
                        println!("{}", net_anomaly_sentinel::notifier::human(&findings));
                    }
                }
                Err(error) => {
                    eprintln!("scan failed: {error}");
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::WatchLog {
            path,
            interval_sec,
            threshold,
            window_sec,
            max_bytes,
            iterations,
        }) => {
            let path = path.unwrap_or_else(|| PathBuf::from("/var/log/messages"));
            if let Err(error) = net_anomaly_sentinel::watch::watch_log(
                &path,
                interval_sec,
                threshold,
                window_sec,
                max_bytes,
                iterations,
            ) {
                eprintln!("watch failed: {error}");
                std::process::exit(1);
            }
        }
        None => run_tui(None, 5, 60, 1_048_576, 2),
    }
}

fn run_tui(
    path: Option<PathBuf>,
    threshold: usize,
    window_sec: u64,
    max_bytes: u64,
    interval_sec: u64,
) {
    let path = path.unwrap_or_else(|| PathBuf::from("/var/log/messages"));
    if let Err(error) =
        net_anomaly_sentinel::tui::run(path, threshold, window_sec, max_bytes, interval_sec)
    {
        eprintln!("no se pudo iniciar la TUI: {error}");
        std::process::exit(1);
    }
}
