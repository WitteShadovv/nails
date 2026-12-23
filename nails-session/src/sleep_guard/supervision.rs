// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Supervision of the sleep guard: it may not stop working unseen.
//!
//! The guard's unit restarts it whenever it ends (`Restart=always`) and
//! never stops trying on its own (`StartLimitIntervalSec=0`), and a systemd
//! watchdog kills and restarts a guard that is frozen ([`ping_watchdog`]).
//! Each start of the guard in a session is recorded in a ledger in the
//! runtime directory on `/run`, one line of Unix seconds per start
//! ([`record_start`]), which [`judge`] reads:
//!
//! - the first start is the session's own;
//! - every later one is a restart: the guard was down for a moment, and says
//!   so (a desktop alert, and `status` shows how many);
//! - more than [`RESTART_LIMIT`] starts within [`RESTART_WINDOW_SECS`] mean
//!   the guard cannot be restored: it fails closed and powers off, as the
//!   watcher and the guard do where they cannot run in their domain.
//!
//! A ledger that cannot be read or written (a full `/run`, say) means the
//! starts cannot be counted, so a guard that keeps ending would be restarted
//! for ever: it counts as lost too. So does a start that has not reported
//! its inhibitors held within [`START_DEADLINE`] ([`StartDeadline`]): a
//! guard that hangs on the way there guards nothing, and nothing restarts it.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The ledger's file name in the runtime directory. Neutral.
pub const STARTS_NAME: &str = "power-starts";

/// The window in which starts count towards [`RESTART_LIMIT`].
pub const RESTART_WINDOW_SECS: u64 = 60;

/// The most starts within [`RESTART_WINDOW_SECS`] before the guard counts
/// as lost.
pub const RESTART_LIMIT: usize = 5;

/// How long a start of the guard has to report itself started before it
/// counts as lost: as long as [`RESTART_WINDOW_SECS`], twice the watchdog's
/// timeout and more than a D-Bus call's 25 s.
pub const START_DEADLINE: Duration = Duration::from_secs(RESTART_WINDOW_SECS);

/// The deadline of one start of the guard, on a thread of its own, so
/// whatever hangs the start cannot hang it too.
#[derive(Debug)]
pub struct StartDeadline(std::sync::mpsc::Sender<()>);

impl StartDeadline {
    /// Run `on_lost` unless [`StartDeadline::started`] is called within
    /// `limit`. A thread that cannot be started runs it at once.
    pub fn arm<F>(limit: Duration, on_lost: F) -> Self
    where
        F: FnOnce() + Send + 'static,
    {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        let (started, wait) = channel();
        let on_lost = std::sync::Arc::new(std::sync::Mutex::new(Some(on_lost)));
        let lose = {
            let on_lost = on_lost.clone();
            move || {
                let taken = on_lost.lock().ok().and_then(|mut f| f.take());
                if let Some(on_lost) = taken {
                    on_lost();
                }
            }
        };
        let spawned = std::thread::Builder::new()
            .name("start-deadline".to_string())
            .spawn(move || {
                if wait.recv_timeout(limit) == Err(RecvTimeoutError::Timeout) {
                    // Dropped first: `started` then knows it came too late.
                    drop(wait);
                    lose();
                }
            });
        if let Err(e) = spawned {
            tracing::warn!(error = %e, "Could not start the guard's start deadline");
            if let Some(on_lost) = on_lost.lock().ok().and_then(|mut f| f.take()) {
                on_lost();
            }
        }
        Self(started)
    }

    /// The guard has started: `true` where that was in time.
    pub fn started(self) -> bool {
        self.0.send(()).is_ok()
    }
}

/// What one start of the guard is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// The session's first start of the guard.
    First,
    /// A start again after the guard ended: `before` starts came before it.
    Restarted {
        /// The starts before this one.
        before: usize,
    },
    /// Too many starts too fast: the guard cannot be restored.
    Lost {
        /// The starts before this one.
        before: usize,
    },
}

/// The ledger in `runtime_dir`.
pub fn starts_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(STARTS_NAME)
}

/// The start times in a ledger's text; a line that is no number is skipped.
pub fn parse(text: &str) -> Vec<u64> {
    text.lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect()
}

/// What a start at `now` is, after the starts `previous`.
pub fn judge(previous: &[u64], now: u64) -> Start {
    if previous.is_empty() {
        return Start::First;
    }
    let before = previous.len();
    let recent = previous
        .iter()
        .filter(|&&at| now.saturating_sub(at) < RESTART_WINDOW_SECS)
        .count()
        + 1;
    if recent > RESTART_LIMIT {
        Start::Lost { before }
    } else {
        Start::Restarted { before }
    }
}

/// Record a start at `now` in the ledger at `path` and say what it is. A
/// ledger that is not there yet is empty; the file is made private (0600).
pub fn record_start(path: &Path, now: u64) -> io::Result<Start> {
    record_start_with(path, now, append_line)
}

/// [`record_start`], writing the new line through `append`.
pub fn record_start_with(
    path: &Path,
    now: u64,
    append: impl FnOnce(&Path, &str) -> io::Result<()>,
) -> io::Result<Start> {
    let previous = match std::fs::read_to_string(path) {
        Ok(text) => parse(&text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let start = judge(&previous, now);
    append(path, &format!("{now}\n"))?;
    Ok(start)
}

/// Append `line` to the file at `path`, making it private (0600).
fn append_line(path: &Path, line: &str) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?
        .write_all(line.as_bytes())
}

/// How many times the guard was restarted in this session, by the ledger in
/// `runtime_dir`: `None` where there is no ledger or it cannot be read.
pub fn restarts(runtime_dir: &Path) -> Option<usize> {
    let text = std::fs::read_to_string(starts_path(runtime_dir)).ok()?;
    Some(parse(&text).len().saturating_sub(1))
}

/// How often to ping the watchdog for the `WATCHDOG_USEC` and `WATCHDOG_PID`
/// systemd gives this process `pid`: half its timeout, or `None` where no
/// watchdog is asked for this process.
pub fn watchdog_interval(
    usec: Option<&str>,
    watchdog_pid: Option<&str>,
    pid: u32,
) -> Option<Duration> {
    if let Some(watchdog_pid) = watchdog_pid
        && watchdog_pid.trim().parse::<u32>().ok() != Some(pid)
    {
        return None;
    }
    let usec: u64 = usec?.trim().parse().ok().filter(|&usec| usec > 0)?;
    Some(Duration::from_micros(usec / 2).max(Duration::from_millis(100)))
}

/// Ping the systemd watchdog of this process from a thread of its own, for
/// as long as the process runs, where its unit asks for one (`WatchdogSec=`).
/// A guard that is frozen (stopped, or wedged as a whole) stops pinging, and
/// systemd kills it and starts it again.
pub fn ping_watchdog() {
    let usec = std::env::var("WATCHDOG_USEC").ok();
    let pid = std::env::var("WATCHDOG_PID").ok();
    let Some(every) = watchdog_interval(usec.as_deref(), pid.as_deref(), std::process::id()) else {
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("watchdog".to_string())
        .spawn(move || {
            loop {
                let sent = std::env::var_os("NOTIFY_SOCKET")
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
                    .and_then(|socket| notify(&socket, "WATCHDOG=1"));
                if let Err(e) = sent {
                    tracing::warn!(error = %e, "Could not ping the service watchdog");
                }
                std::thread::sleep(every);
            }
        });
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "Could not start the service watchdog thread");
    }
}

/// Send `state` to the service manager's notification socket `path`
/// (`NOTIFY_SOCKET`; a leading `@` names an abstract socket).
fn notify(path: &std::ffi::OsStr, state: &str) -> io::Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let bytes = path.as_encoded_bytes();
    let addr = match bytes.strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(Path::new(path))?,
    };
    let sent = UnixDatagram::unbound()?.send_to_addr(state.as_bytes(), &addr)?;
    if sent != state.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_start_is_the_sessions_own() {
        assert_eq!(judge(&[], 1000), Start::First);
    }

    #[test]
    fn a_later_start_is_a_restart() {
        assert_eq!(judge(&[1000], 1002), Start::Restarted { before: 1 });
        // Old starts never add up to a loss.
        let spread: Vec<u64> = (0..20).map(|i| i * RESTART_WINDOW_SECS).collect();
        assert_eq!(
            judge(&spread, 20 * RESTART_WINDOW_SECS),
            Start::Restarted { before: 20 }
        );
    }

    #[test]
    fn too_many_starts_too_fast_lose_the_guard() {
        let starts: Vec<u64> = (0..RESTART_LIMIT as u64).map(|i| 1000 + 2 * i).collect();
        let now = 1000 + 2 * RESTART_LIMIT as u64;
        assert_eq!(
            judge(&starts, now),
            Start::Lost {
                before: RESTART_LIMIT
            }
        );
        assert_eq!(
            judge(&starts[1..], now),
            Start::Restarted {
                before: RESTART_LIMIT - 1
            }
        );
    }

    #[test]
    fn the_ledger_records_each_start_and_counts_the_restarts() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(restarts(dir.path()), None);
        let path = starts_path(dir.path());
        assert_eq!(record_start(&path, 1000).unwrap(), Start::First);
        assert_eq!(restarts(dir.path()), Some(0));
        assert_eq!(
            record_start(&path, 1500).unwrap(),
            Start::Restarted { before: 1 }
        );
        assert_eq!(restarts(dir.path()), Some(1));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_ledger_that_cannot_be_written_is_an_error() {
        let path = Path::new("/nonexistent-dir-for-test").join(STARTS_NAME);
        assert!(record_start(&path, 1).is_err());
    }

    #[test]
    fn a_start_that_hangs_past_its_deadline_is_lost() {
        let (lost, told) = std::sync::mpsc::channel();
        let deadline = StartDeadline::arm(Duration::from_millis(20), move || {
            lost.send(()).unwrap();
        });
        told.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(!deadline.started());
    }

    #[test]
    fn a_start_reported_in_time_is_not_lost() {
        let (lost, told) = std::sync::mpsc::channel::<()>();
        let deadline = StartDeadline::arm(Duration::from_secs(600), move || {
            lost.send(()).unwrap();
        });
        assert!(deadline.started());
        // The deadline's thread ends without running it, dropping the sender.
        assert_eq!(
            told.recv_timeout(Duration::from_secs(10)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn junk_lines_are_skipped() {
        assert_eq!(parse("1\nx\n 3 \n\n"), [1, 3]);
    }

    #[test]
    fn the_watchdog_pings_at_half_its_timeout_for_its_own_process() {
        assert_eq!(
            watchdog_interval(Some("30000000"), None, 7),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            watchdog_interval(Some("30000000"), Some("7"), 7),
            Some(Duration::from_secs(15))
        );
        assert_eq!(watchdog_interval(Some("30000000"), Some("8"), 7), None);
        assert_eq!(watchdog_interval(None, None, 7), None);
        assert_eq!(watchdog_interval(Some("0"), None, 7), None);
        assert_eq!(watchdog_interval(Some("junk"), None, 7), None);
        assert_eq!(
            watchdog_interval(Some("10"), None, 7),
            Some(Duration::from_millis(100))
        );
    }

    #[test]
    fn the_watchdog_is_notified_over_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("notify");
        let receiver = std::os::unix::net::UnixDatagram::bind(&socket).unwrap();
        notify(socket.as_os_str(), "WATCHDOG=1").unwrap();
        let mut buf = [0u8; 32];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"WATCHDOG=1");
    }

    #[test]
    fn the_ledger_name_is_neutral() {
        assert!(!STARTS_NAME.to_ascii_lowercase().contains("nails"));
    }
}
