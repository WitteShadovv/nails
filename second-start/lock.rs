// The first program of the second start.   lock PROGRAM...
// It takes away from every later program, also from those with full rights, what could write to a
// closed disk or switch swap on or off. Then it becomes systemd.
//   lock hide DISK NUMBER   takes one part of a disk out of this running Linux, not off the disk
//   lock close N   closes the mapped disks that nobody uses, and Linux forgets their keys. Empties the swap too, and
//                  sends zeros through N pairs of sockets
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::{fs::OpenOptionsExt, net::UnixStream, process::CommandExt};
use std::process::Command;

// Rust has no words of its own for these
unsafe extern "C" {
    safe fn fork() -> i32;
    safe fn socket(family: i32, kind: i32, protocol: i32) -> i32;
    fn bind(socket: i32, address: &[u32; 3], size: u32) -> i32;
    fn setsockopt(socket: i32, level: i32, name: i32, value: &i32, size: u32) -> i32;
    fn ioctl(file: i32, order: i32, ...) -> i32;
    fn madvise(place: *mut u8, length: usize, order: i32) -> i32;
    fn prctl(order: i32, ...) -> i32;
    safe fn sched_setaffinity(who: i32, size: usize, cpus: &u128) -> i32;
    fn sigprocmask(how: i32, signals: &[u64; 16], old: *mut u64) -> i32;
}

const BLKROSET: u32 = 0x125d;
const BLKPG: u32 = 0x1269;
// Only the last 16 bits of each number: kind and number, without the size. tests/lock.c compares
// them with the headers of Linux. In this order:
// - closed or open, parts of disks (BLKRRPART), mapped disks (DM_DEV_CREATE, DM_TABLE_LOAD)
// - what empties free room or the journal, even of a disk that can only be read (FITRIM,
//   EXT4_IOC_CHECKPOINT) or leaves a mark in the journal (EXT4_IOC_SHUTDOWN)
// - raw commands to SCSI, USB and SATA disks (SG_IO, CDROM_SEND_PACKET, HDIO_DRIVE_TASK and _CMD),
//   to eMMC (MMC_IOC_CMD, MMC_IOC_MULTI_CMD) and to NVMe (NVME_IOCTL_ADMIN_CMD, SUBMIT_IO, IO_CMD,
//   ADMIN64_CMD, IO64_CMD, IO64_CMD_VEC)
const REFUSED: [u32; 20] = [
    BLKROSET, BLKPG, 0x125f, 0xfd03, 0xfd09, 0x5879, 0x662b, 0x587d, 0x2285, 0x5393, 0x031e,
    0x031f, 0xb300, 0xb301, 0x4e41, 0x4e42, 0x4e43, 0x4e47, 0x4e48, 0x4e49,
];

fn order<T>(disk: &str, order: u32, value: &T) {
    let mut way = File::options();
    // without waiting, for a drive without a disc. And BLKDISCARD wants a file that is open for writing
    way.read(true).write(order == 0x1277).custom_flags(0o4000);
    let file = way.open(disk);
    _ = file.map(|f| unsafe { ioctl(f.as_raw_fd(), order as i32, value as *const T) });
}

// stays beside systemd and closes every disk that appears later, like a stick
fn watch(mut news: File) -> ! {
    // all signals are held back from the start. Only the one that ends us may come, number 15
    unsafe { sigprocmask(1, &[1 << 14; 16], std::ptr::null_mut()) };
    let mut text = [0; 8192];
    loop {
        let n = news.read(&mut text).unwrap_or(0);
        let news = String::from_utf8_lossy(&text[..n]);
        let field = |key| news.split('\0').find_map(|line| line.strip_prefix(key));
        let name = field("DEVNAME=").unwrap_or("");
        match field("SUBSYSTEM=") {
            Some("block") if !["loop", "ram", "zram"].iter().any(|x| name.starts_with(x)) => {
                order(&format!("/dev/{name}"), BLKROSET, &1);
            }
            // Behind /dev/sg0 lies a disk too, and an ordinary write to it is a raw command. Who
            // opens it alone (O_EXCL, O_NONBLOCK) and never closes it keeps everybody else out
            Some("scsi_generic") => {
                let mut way = File::options();
                let door = way.read(true).write(true).custom_flags(0o4200);
                _ = door.open(format!("/dev/{name}")).map(std::mem::forget);
            }
            _ => (),
        }
    }
}

// one step of the filter: what to do, how far to jump when it is equal and when not, the value
#[repr(C)]
struct Step(u16, u8, u8, u32);
#[repr(align(4096))]
struct Pages([u8; 61440]);

// A seccomp filter. It stays with every program that is started later
fn lock() -> bool {
    let (load, and, equal, answer) = (0x20, 0x54, 0x15, 0x06);
    let (yes, not_permitted) = (0x7fff0000, 0x00050001);
    let refuse = |value| [Step(equal, 0, 1, value), Step(answer, 0, 0, not_permitted)];
    let mut f = vec![];
    // the numbers of swapon, swapoff and ioctl for programs of 64 and of 32 bits. Without swapoff
    // nobody can lay our swap in memory onto a disk
    for (kind, on, off, ioctl) in [(0xc000003e, 167, 168, 16), (0x40000003, 87, 115, 54)] {
        let mut part = vec![Step(load, 0, 0, 0)];
        // 425 is io_uring_setup, a second way to send raw commands to NVMe
        part.extend([on, off, 425].into_iter().flat_map(refuse));
        part.extend([Step(equal, 1, 0, ioctl), Step(answer, 0, 0, yes)]);
        part.push(Step(load, 0, 0, 24));
        // SCSI_IOCTL_SEND_COMMAND. The whole number, because CUDA has one that ends like this
        part.extend(refuse(1));
        part.push(Step(and, 0, 0, 0xffff));
        part.extend(REFUSED.into_iter().flat_map(refuse));
        // 0x70c0 to 0x70ff are orders to the lock inside a drive (IOC_PR_, IOC_OPAL_)
        part.push(Step(and, 0, 0, 0xffc0));
        part.extend(refuse(0x70c0));
        part.push(Step(answer, 0, 0, yes));
        f.extend([Step(load, 0, 0, 4), Step(equal, 0, part.len() as u8, kind)]);
        f.extend(part);
    }
    f.push(Step(answer, 0, 0, yes));
    unsafe { prctl(22, 2, &[f.len() as u64, f.as_ptr() as u64]) == 0 }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match &args[..] {
        [hide, disk, number] if hide == "hide" => {
            let mut part = [0i32; 38]; // struct blkpg_partition, the number is its fifth word
            part[4] = number.parse().unwrap_or(0);
            // Linux refuses it for a part that is in use
            order(disk, BLKPG, &[2, 152, part.as_ptr() as u64]);
        }
        [close, many] if close == "close" => {
            let mut all = [0i32; 78]; // struct dm_ioctl, with its version and its size
            (all[0], all[3]) = (4, 312);
            order("/dev/mapper/control", 0xc138fd01, &all); // DM_REMOVE_ALL
            // Nobody can switch the swap in the memory (zram) off any more, but it forgets everything when told to
            let size = File::open("/dev/zram0").and_then(|mut f| f.seek(SeekFrom::End(0)));
            order("/dev/zram0", 0x1277, &[0, size.unwrap_or(0)]); // BLKDISCARD
            // What went through the sockets of programs, also the clipboard and the Wi-Fi password, lies in small
            // pieces that Linux shares out itself. So zeros go through there too, in all sizes
            let pairs = (0..many.parse().unwrap_or(200)).map_while(|_| UnixStream::pair().ok());
            let full = pairs.enumerate().inspect(|(n, (one, _))| {
                _ = one.set_nonblocking(true);
                while (&*one).write(&[0; 32768][..64 << (n % 10)]).is_ok() {} // until it is full
            });
            let _full: Vec<_> = full.collect();
            // On each processor the swap still has a copy of the last page that went in, of the last one that lay across
            // two pages when it was pressed together, and of the last text that came back. So three kinds of random pages
            // go there and back. A processor that is off takes no program, and Linux frees its copies as they are.
            // A page that came to one processor can not go out from the next, so each gets new ones
            let mut pages = Pages([0; 61440]);
            let kind = |n| [255, 255 * u8::from(n % 4096 < 3560), 63][n / 4096 % 3];
            for cpu in 0..128 {
                sched_setaffinity(0, 16, &(1 << cpu)); // no harm when there is none with this number
                unsafe { madvise(pages.0.as_mut_ptr(), 61440, 4) }; // MADV_DONTNEED
                _ = File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut pages.0));
                (0..61440).for_each(|n| pages.0[n] &= kind(n));
                unsafe { madvise(pages.0.as_mut_ptr(), 61440, 21) }; // MADV_PAGEOUT
                std::hint::black_box(pages.0.iter().max());
            }
        }
        [program, rest @ ..] => {
            let news = socket(16, 0o2000003, 15); // what Linux tells about devices
            // room for 100,000 of them, because Linux never tells twice what we did not take in time
            unsafe { setsockopt(news, 1, 33, &(1 << 27), 4) };
            let heard = unsafe { bind(news, &[16, 0, 1], 12) } == 0;
            match fork() {
                0 if heard => watch(unsafe { File::from_raw_fd(news) }),
                1.. if heard && lock() => {
                    // for SELinux the label of every start. Others do not look at this
                    _ = std::fs::write("/proc/self/attr/exec", "system_u:system_r:init_t:s0");
                    _ = Command::new(program).args(rest).exec();
                }
                _ => (), // Linux stops here then. No second system without the lock
            }
        }
        _ => (),
    }
}
