use anyhow::{Context, Result, ensure};
use oxrift::runtime::gui::Controller;
use std::io::{self, BufRead, Read, Write};

// Private child pipes, never a network listener. EOF means the parent exited.
const LIMIT: u64 = 16 * 1024 * 1024 + 1;
pub async fn serve(address: Option<&std::ffi::OsStr>) -> Result<()> {
    crate::logging::enable_events();
    let mut controller = Controller::default();
    let result = match address {
        None => run(&mut controller).await,
        Some(path) => channel(&mut controller, path).await,
    };
    controller.stop().await?;
    result
}
async fn run(controller: &mut Controller) -> Result<()> {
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
        let (response, quit) = dispatch(controller, &bytes).await?;
        let mut stdout = io::stdout().lock();
        stdout.write_all(&response)?;
        stdout.flush()?;
        if quit {
            return Ok(());
        }
    }
}

async fn dispatch(controller: &mut Controller, bytes: &[u8]) -> Result<(Vec<u8>, bool)> {
    let bytes = bytes
        .strip_suffix(b"\n")
        .context("incomplete or oversized control frame")?;
    let response = controller.request(bytes).await;
    let quit = controller.stop_requested();
    let mut line = serde_json::to_vec(&response)?;
    line.push(b'\n');
    Ok((line, quit))
}
async fn channel(controller: &mut Controller, path: &std::ffi::OsStr) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    #[cfg(windows)]
    let pipe = {
        let name = path
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\.\pipe\"))
            .context("expected a local named pipe")?;
        ensure!(
            !name.is_empty() && !name.contains(['\\', '/']),
            "invalid pipe name"
        );
        tokio::net::windows::named_pipe::ClientOptions::new().open(path)?
    };
    #[cfg(unix)]
    let pipe = {
        let stream = tokio::net::UnixStream::connect(std::path::Path::new(path)).await?;
        // Only accept control from a host with the same effective uid.
        ensure!(
            stream.peer_cred()?.uid() == unsafe { libc::geteuid() },
            "IPC user mismatch"
        );
        stream
    };
    let (read, mut write) = tokio::io::split(pipe);
    let mut input = BufReader::new(read);
    loop {
        let mut frame = Vec::new();
        if (&mut input)
            .take(LIMIT)
            .read_until(b'\n', &mut frame)
            .await?
            == 0
        {
            return Ok(());
        }
        let (response, quit) = dispatch(controller, &frame).await?;
        write.write_all(&response).await?;
        write.flush().await?;
        if quit {
            return Ok(());
        }
    }
}
