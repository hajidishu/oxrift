use anyhow::{Result, ensure};
use oxrift::runtime::gui::Controller;
use std::io::{self, BufRead, Read, Write};

// Private child pipes, never a network listener. EOF means the parent exited.
pub async fn serve() -> Result<()> {
    crate::logging::enable_events();
    let mut controller = Controller::default();
    let result = run(&mut controller).await;
    controller.stop().await?;
    result
}
async fn run(controller: &mut Controller) -> Result<()> {
    const LIMIT: u64 = 16 * 1024 * 1024 + 1;
    loop {
        let bytes = tokio::task::spawn_blocking(|| {
            let mut bytes = Vec::new();
            io::stdin()
                .lock()
                .take(LIMIT)
                .read_until(b'\n', &mut bytes)?;
            Ok::<_, io::Error>(bytes)
        })
        .await??;
        if bytes.is_empty() {
            return Ok(());
        }
        ensure!(
            bytes.ends_with(b"\n"),
            "incomplete or oversized control frame"
        );
        let response = controller.request(&bytes[..bytes.len() - 1]).await;
        let quit = response["ok"] == true
            && serde_json::from_slice::<serde_json::Value>(&bytes)?["op"] == "stop";
        let mut stdout = io::stdout().lock();
        serde_json::to_writer(&mut stdout, &response)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
        if quit {
            return Ok(());
        }
    }
}
