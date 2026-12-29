//! Ends `cloudflared` when evapod is gone, however that happened.
//!
//! A program that is killed cannot take its children with it. So a second, tiny evapod stands between
//! the two and holds one end of a pipe. When the first one goes, the kernel closes the other end.

use std::{ffi::OsString, process::Stdio, time::Duration};

use anyhow::Context;
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
    time::timeout,
};

/// The hidden command of `evapod` that ends in [`guard`]. Its arguments are the milliseconds that the
/// program may take to stop, the program, and the program's own arguments.
pub const COMMAND: &str = "__guard";

/// Runs `program` until it ends, or until standard input ends. Returns the code to exit with.
pub async fn guard(program: OsString, args: Vec<OsString>, grace: Duration) -> anyhow::Result<i32> {
    let mut child = Command::new(&program)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("cannot start {}", program.display()))?;
    let parent_is_gone = async {
        // Nobody writes anything. An error says the same as the end.
        let _ = tokio::io::stdin().read(&mut [0]).await;
    };
    tokio::select! {
        ended = child.wait() => return Ok(code(ended?)),
        () = parent_is_gone => {}
        () = asked_to_stop() => {}
    }
    terminate(&mut child, grace).await?;
    Ok(0)
}

/// Ends whatever is left of the guard with this process number, which began a group of its own.
pub(super) async fn end_group(guard: u32) {
    #[cfg(unix)]
    {
        // An error means that nobody is left.
        let _ = Command::new("/bin/kill")
            .args(["-KILL", "--", &format!("-{guard}")])
            .stderr(Stdio::null())
            .status()
            .await;
    }
    #[cfg(not(unix))]
    let _ = guard;
}

fn code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        // As a shell does it.
        return 128 + signal;
    }
    status.code().unwrap_or(1)
}

async fn asked_to_stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            terminate.recv().await;
            return;
        }
    }
    std::future::pending().await
}

/// Asks the child to stop, once, then kills it. `cloudflared` finishes the requests under way after the
/// first signal and dies of a second one.
async fn terminate(child: &mut Child, grace: Duration) -> anyhow::Result<()> {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // The standard library has no way to send SIGTERM, and one signal is not worth unsafe code.
        let asked = Command::new("/bin/kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await;
        if asked.is_ok_and(|status| status.success()) && timeout(grace, child.wait()).await.is_ok()
        {
            return Ok(());
        }
    }
    child.kill().await?;
    Ok(())
}
