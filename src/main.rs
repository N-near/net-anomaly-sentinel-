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
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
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
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::ScanLog {
            path,
            threshold,
            window_sec,
            json,
            max_bytes,
        } => {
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
    }
}
