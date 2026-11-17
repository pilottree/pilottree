//! A program on a terminal of its own, for what a person types into and
//! looks at.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::exec::{As, Cmd, plan};

/// What goes into a terminal.
#[derive(Debug, PartialEq, Eq)]
pub enum TermIn {
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
}

/// A running terminal. Dropping either end ends the program on it.
pub struct Terminal {
    pub input: mpsc::Sender<TermIn>,
    pub output: mpsc::Receiver<Vec<u8>>,
}

/// Starts a program on a new terminal. What it prints is read only as fast
/// as `output` is emptied, while what is typed keeps going in: a program
/// that floods can still be interrupted.
pub fn spawn(who: As<'_>, cmd: &Cmd, cols: u16, rows: u16) -> std::io::Result<Terminal> {
    if cmd.argv.is_empty() {
        return Err(std::io::Error::other("no program to run"));
    }
    let (argv, env) = plan(who, cmd);
    let (pty, pts) = pty_process::open().map_err(std::io::Error::other)?;
    pty.resize(pty_process::Size::new(rows, cols))
        .map_err(std::io::Error::other)?;
    let mut command = pty_process::Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .envs(&env)
        .kill_on_drop(true);
    if let Some(cwd) = &cmd.cwd {
        command = command.current_dir(cwd);
    }
    let mut child = command.spawn(pts).map_err(std::io::Error::other)?;

    let (input, mut typed) = mpsc::channel::<TermIn>(64);
    let (printed, output) = mpsc::channel::<Vec<u8>>(8);
    tokio::spawn(async move {
        let (mut reader, mut writer) = pty.into_split();
        let mut buffer = vec![0u8; 16 * 1024];
        let mut pending: Option<Vec<u8>> = None;
        loop {
            tokio::select! {
                read = reader.read(&mut buffer), if pending.is_none() => match read {
                    // The program closed its side (EIO on Linux) or ended.
                    Ok(0) | Err(_) => break,
                    Ok(n) => pending = Some(buffer[..n].to_vec()),
                },
                permit = printed.reserve(), if pending.is_some() => match permit {
                    Ok(permit) => permit.send(pending.take().expect("checked")),
                    Err(_) => break,
                },
                message = typed.recv() => match message {
                    Some(TermIn::Data(data)) => {
                        if writer.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Some(TermIn::Resize { cols, rows }) => {
                        let _ = writer.resize(pty_process::Size::new(rows, cols));
                    }
                    None => break,
                },
                _ = child.wait() => {
                    // What it printed last may still be on its way.
                    while let Ok(Ok(n)) = tokio::time::timeout(
                        std::time::Duration::from_millis(50),
                        reader.read(&mut buffer),
                    )
                    .await
                    {
                        if n == 0 || printed.send(buffer[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    break;
                }
            }
        }
        let _ = child.kill().await;
    });
    Ok(Terminal { input, output })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_until(terminal: &mut Terminal, needle: &str) -> String {
        let mut seen = String::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while !seen.contains(needle) {
            let chunk = tokio::time::timeout_at(deadline, terminal.output.recv())
                .await
                .unwrap_or_else(|_| panic!("never saw {needle:?} in {seen:?}"));
            match chunk {
                Some(bytes) => seen.push_str(&String::from_utf8_lossy(&bytes)),
                None => panic!("the terminal ended before {needle:?}: {seen:?}"),
            }
        }
        seen
    }

    #[tokio::test]
    async fn what_is_typed_reaches_the_program_and_what_it_prints_comes_back() {
        let cmd = Cmd::new(["sh", "-c", "stty size; read line; echo \"got:$line\""]);
        let mut terminal = spawn(As::Me, &cmd, 97, 31).unwrap();
        // The program sees the size it was given.
        read_until(&mut terminal, "31 97").await;
        terminal
            .input
            .send(TermIn::Data(b"hello\n".to_vec()))
            .await
            .unwrap();
        read_until(&mut terminal, "got:hello").await;
        // It ended: so does the terminal.
        while terminal.output.recv().await.is_some() {}
    }

    #[tokio::test]
    async fn a_resize_reaches_the_program() {
        let cmd = Cmd::new(["sh", "-c", "read a; stty size; read b"]);
        let mut terminal = spawn(As::Me, &cmd, 80, 24).unwrap();
        terminal
            .input
            .send(TermIn::Resize {
                cols: 132,
                rows: 43,
            })
            .await
            .unwrap();
        terminal
            .input
            .send(TermIn::Data(b"\n".to_vec()))
            .await
            .unwrap();
        read_until(&mut terminal, "43 132").await;
    }

    #[tokio::test]
    async fn a_flood_does_not_keep_an_interrupt_out() {
        let mut terminal = spawn(As::Me, &Cmd::new(["yes", "flood"]), 80, 24).unwrap();
        read_until(&mut terminal, "flood").await;
        // Nobody reads for a while: the program is held back, not the keys.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        terminal.input.send(TermIn::Data(vec![3])).await.unwrap();
        let ended = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while terminal.output.recv().await.is_some() {}
        })
        .await;
        assert!(ended.is_ok(), "Ctrl-C did not end the flood");
    }
}
