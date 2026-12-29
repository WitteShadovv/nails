// Waits in memory for the last moment of an ordinary power-off. Then it puts our program where
// systemd looks for one.   wait SECONDS DISK...   The disks are those that must stay unlocked.
use std::os::unix::{fs::DirBuilderExt, process::CommandExt};
use std::process::{Command, Stdio};
use std::{env, fs, io, thread, time::Duration};

const LAST: &str = "/proc/1/root/run/initramfs"; // here systemd looks

unsafe extern "C" {
    fn close(file: i32) -> i32;
}

// since the laptop was switched on, with the time it slept
fn seconds() -> io::Result<u64> {
    let text = fs::read_to_string("/proc/uptime")?;
    Ok(text.split('.').next().map_or(0, |s| s.parse().unwrap_or(0)))
}

fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().collect();
    if !args[0].starts_with('@') {
        // nothing from the terminal that started us stays open, it would hold the normal system
        (3..1024).for_each(|file| _ = unsafe { close(file) });
        // systemd leaves a program of root with the sign @ alive until the end
        let mut again = Command::new(env::current_exe()?);
        again.arg0("@wait").args(&args[1..]).stdin(Stdio::null());
        return Err(again.stdout(Stdio::null()).stderr(Stdio::null()).exec());
    }
    let end = seconds()? + args.get(1).map_or(0, |s| s.parse().unwrap_or(0));
    let _open: Vec<_> = args.iter().skip(2).map(fs::File::open).collect();
    let line = loop {
        // the name first: once it is the new one, the words are not the old ones any more
        let name = fs::read_to_string("/proc/1/comm")?;
        let line = fs::read("/proc/1/cmdline")?;
        if name.starts_with("systemd-shutdow") && line.len() > 1 {
            break line;
        }
        if seconds()? > end {
            return Ok(()); // nobody switched off, so nothing of us stays
        }
        thread::sleep(Duration::from_millis(50));
    };
    // only "Power off" brings the second start, "Restart" stays a restart
    if line.split(|&c| c == 0).nth(1) != Some(b"poweroff") {
        return Ok(());
    }
    _ = fs::DirBuilder::new().mode(0o700).create(LAST);
    for file in ["busybox", "shutdown"] {
        fs::copy(format!("/{file}"), format!("{LAST}/half"))?;
        // in one step, so a half file is never started
        fs::rename(format!("{LAST}/half"), format!("{LAST}/{file}"))?;
    }
    loop {
        thread::park(); // keeps the disks and the tools until our program ends this one
    }
}
