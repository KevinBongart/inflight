//! Runs the tools macOS ships, always with a time limit.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

/// Time limit for commands that only look at this Mac.
pub const LOCAL: Duration = Duration::from_secs(5);

/// What a finished command printed.
#[derive(Debug)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
}

/// Runs a command, or gives None if it can't start or outlives `timeout`.
///
/// A failing command still returns its output: ping and curl use their exit
/// code to report ordinary network failures.
pub fn run(program: &str, args: &[&str], timeout: Duration) -> Option<Output> {
    run_with_input(program, args, String::new(), timeout)
}

/// Same as [`run`], and hands `input` to the command.
pub fn run_with_input(
    program: &str,
    args: &[&str],
    input: String,
    timeout: Duration,
) -> Option<Output> {
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    // On its own thread, so a command that never reads can't block us. One
    // that quits early breaks the pipe, which is fine.
    thread::spawn(move || stdin.write_all(input.as_bytes()));
    let stdout = drain(child.stdout.take()?);
    let stderr = drain(child.stderr.take()?);

    let finished = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => break false,
        }
    };
    if !finished {
        child.kill().ok();
        child.wait().ok();
        return None;
    }
    // Something the command left running could hold these open forever.
    let read = |pipe: Receiver<String>| {
        let left = deadline.saturating_duration_since(Instant::now());
        pipe.recv_timeout(left.max(Duration::from_millis(100))).ok()
    };
    Some(Output {
        stdout: read(stdout)?,
        stderr: read(stderr)?,
    })
}

/// Reads a pipe in the background, so a chatty command never fills it up and
/// gets stuck.
fn drain(mut pipe: impl Read + Send + 'static) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes).ok();
        sender.send(String::from_utf8_lossy(&bytes).into_owned())
    });
    receiver
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str, timeout: Duration) -> Option<Output> {
        run("/bin/sh", &["-c", script], timeout)
    }

    #[test]
    fn returns_both_outputs_even_when_the_command_fails() {
        let out = sh("echo out; echo err >&2; exit 3", LOCAL).unwrap();
        assert_eq!(out.stdout, "out\n");
        assert_eq!(out.stderr, "err\n");
    }

    #[test]
    fn passes_input() {
        let out = run_with_input("/bin/cat", &[], "hello".into(), LOCAL).unwrap();
        assert_eq!(out.stdout, "hello");
    }

    #[test]
    fn missing_command_is_none() {
        assert!(run("/nonexistent/tool", &[], LOCAL).is_none());
    }

    #[test]
    fn gives_up_on_time() {
        let start = Instant::now();
        assert!(sh("exec sleep 30", Duration::from_millis(200)).is_none());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_leftover_background_process_does_not_hang_us() {
        let start = Instant::now();
        assert!(sh("sleep 8 & echo done", Duration::from_millis(500)).is_none());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn output_larger_than_a_pipe_does_not_get_stuck() {
        let out = sh("head -c 300000 /dev/zero | tr '\\0' x", LOCAL).unwrap();
        assert_eq!(out.stdout.len(), 300_000);
    }

    #[test]
    fn a_command_that_ignores_a_large_input_is_fine() {
        let out = run_with_input("/bin/echo", &["ok"], "x".repeat(300_000), LOCAL).unwrap();
        assert_eq!(out.stdout, "ok\n");
    }

    #[test]
    fn output_that_is_not_text_is_kept_readable() {
        let out = sh("printf 'a\\377b'", LOCAL).unwrap();
        assert_eq!(out.stdout, "a\u{fffd}b");
    }
}
