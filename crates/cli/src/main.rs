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
        // Disabled for now cause monitor and chat windows are still instances
        //std::process::exit(1);
    }

    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        Some(arg) if arg == OsStr::new("--monitor") => {
            return cli::run_monitor().await;
        }
        Some(arg) if arg == OsStr::new("--chat") => {
            let endpoint_id = args
                .next()
                .ok_or_else(|| anyhow::anyhow!("chat window is missing its Pal endpoint ID"))?;
            return cli::run_chat_console(endpoint_id.to_string_lossy().as_ref()).await;
        }
        _ => {}
    }

    cli::run().await
}
