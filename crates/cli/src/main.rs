use std::ffi::OsStr;

mod cli;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        Some(arg) if arg == OsStr::new("--monitor") => {
            return cli::run_monitor().await;
        }
        _ => {}
    }

    cli::run().await
}
