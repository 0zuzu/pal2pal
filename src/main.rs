use std::ffi::OsStr;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(OsStr::new("--monitor")) {
        return pal2pal::cli::run_monitor().await;
    }

    pal2pal::cli::run().await
}
