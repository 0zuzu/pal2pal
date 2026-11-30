use std::ffi::OsStr;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref() {
        Some(arg) if arg == OsStr::new("--monitor") => {
            return pal2pal::cli::run_monitor().await;
        }
        Some(arg) if arg == OsStr::new("--chat") => {
            let endpoint_id = args
                .next()
                .ok_or_else(|| anyhow::anyhow!("chat window is missing its Pal endpoint ID"))?;
            return pal2pal::cli::run_chat_console(endpoint_id.to_string_lossy().as_ref()).await;
        }
        _ => {}
    }

    pal2pal::cli::run().await
}
