use clap::Parser;
use std::{path::PathBuf, sync::atomic::AtomicBool};
#[derive(Parser)]
#[command(
    version,
    about = "Local preflight scanner for folders and ZIP archives"
)]
struct Args {
    selected: Option<PathBuf>,
    #[arg(long, default_value_t = 25)]
    max_file_mib: u64,
    #[arg(long, default_value_t = 100)]
    max_total_mib: u64,
    #[arg(long)]
    metadata_only: bool,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long)]
    gui: bool,
}
fn main() -> std::process::ExitCode {
    let a = Args::parse();
    if a.gui {
        #[cfg(feature = "gui")]
        {
            return if let Err(e) = gui::run(a.selected) {
                eprintln!("{e}");
                1.into()
            } else {
                0.into()
            };
        }
        #[cfg(not(feature = "gui"))]
        {
            eprintln!("Rebuild with --features gui");
            return 1.into();
        }
    }
    let selected = match a.selected {
        Some(p) => p,
        None => {
            eprintln!("Select local folder/ZIP or --gui");
            return 1.into();
        }
    };
    let o = sendcheck::Options {
        max_file: a.max_file_mib.saturating_mul(1024 * 1024),
        max_total: a.max_total_mib.saturating_mul(1024 * 1024),
        verify: !a.metadata_only,
        ..Default::default()
    };
    match sendcheck::audit(&selected, o, &AtomicBool::new(false), |_, _| {}) {
        Ok(r) => {
            if let Some(p) = a.output {
                if let Err(e) = sendcheck::save(&r, &p) {
                    eprintln!("{e}");
                    return 1.into();
                }
            }
            if a.json {
                println!("{}", serde_json::to_string_pretty(&r).unwrap())
            } else {
                println!(
                    "SendCheck | {} | {} files | {} bytes | {} verified | {} skipped",
                    r.kind, r.files, r.bytes, r.verified, r.skipped
                );
                for f in &r.findings {
                    println!("[{}] {} | {} | {}", f.severity, f.code, f.path, f.message)
                }
                println!("{}", r.warning);
            }
            if r.risk() {
                2.into()
            } else {
                0.into()
            }
        }
        Err(e) => {
            eprintln!("{e}");
            1.into()
        }
    }
}
#[cfg(feature = "gui")]
mod gui;
