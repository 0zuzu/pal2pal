use std::ffi::OsStr;

mod cli;

extern crate single_instance;
use single_instance::SingleInstance;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Ensure that only one instance of the app is running
    let instance = SingleInstance::new("pal2pal").unwrap();
    if !instance.is_single() {
        eprintln!("Another instance of pal2pal is already running.");
        // Disabled for now because the monitor uses a separate process.
        //std::process::exit(1);
    }

    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        Some(arg) if arg == OsStr::new("--monitor") => {
            return cli::run_monitor().await;
        }
        _ => {}
    }

    cli::run().await
}
