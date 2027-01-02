// Leaves a mark behind in every kind of memory that programs use, for empty.nix. What it holds is
// free when it ends.
use std::io::{Read, Write, pipe};
use std::os::unix::net::UnixStream;
use std::{fs, process::Command, thread::sleep, time::Duration};

unsafe extern "C" {
    fn shmget(key: i32, size: usize, how: i32) -> i32;
    fn shmat(id: i32, place: usize, how: i32) -> *mut u8;
    fn madvise(place: *mut u8, length: usize, what: i32) -> i32;
}

fn mark(kind: &str, length: usize) -> Vec<u8> {
    let text = format!("MARK-{kind} barley-overfull-unplug-dork-feeble ");
    text.bytes().cycle().take(length).collect()
}

fn main() {
    // pipes, full ones and some with one short line, like between printf and tr
    let mut pipes: Vec<_> = (0..700).map(|_| pipe().unwrap()).collect();
    for (n, (_, end)) in pipes.iter_mut().enumerate() {
        let what = if n < 400 {
            mark("PIPE", 65536)
        } else {
            mark("LINE", 48)
        };
        end.write_all(&what).unwrap();
    }
    let sockets: Vec<_> = (0..200).map(|_| UnixStream::pair().unwrap()).collect();
    for (n, pair) in sockets.iter().enumerate() {
        pair.0.set_nonblocking(true).unwrap();
        let what = mark("SOCK", [97, 400, 1500, 4000][n % 4]);
        for _ in 0..20 {
            _ = (&pair.0).write(&what);
        }
    }
    for n in 0..3000 {
        let name = format!("/t/MARK-NAME barley-overfull-unplug-dork-feeble {n:060}");
        fs::write(&name, "").unwrap();
        if n % 3 == 0 {
            fs::remove_file(name).unwrap();
        }
    }
    let heap = mark("HEAP", 64 << 20);
    // pages with one short line each, like a shell that knows the five words. They go into the swap (21 is
    // MADV_PAGEOUT), where they get about as small as the first page of the swap itself
    // Every second one has the line behind 3000 random numbers. So it stands far back in the copies that Linux makes of
    // such a page, and smaller pages do not go over it
    let mut few = vec![0u8; 2049 << 12];
    let start = few.as_ptr().align_offset(4096);
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut few)
        .unwrap();
    for (n, page) in few[start..][..2048 << 12].chunks_mut(4096).enumerate() {
        let (numbers, line) = (n % 2 * 3000, mark("SWAP", 20 + n % 28));
        page[numbers..].fill(0);
        page[numbers..][..line.len()].copy_from_slice(&line);
    }
    let swapped = unsafe { madvise(few[start..].as_mut_ptr(), 2048 << 12, 21) };
    assert_eq!(swapped, 0);
    // and those come back, as when the person goes on with a program
    let back = few[start + 4096..][..2047 << 12].chunks(4096).step_by(2);
    std::hint::black_box(back.map(|page| page[0]).max());
    let words = String::from_utf8(mark("ARGS", 60000)).unwrap();
    let others = (0..200).map(|_| {
        Command::new("sleep")
            .args(["3", "0"])
            .env("SECRET", &words)
            .spawn()
    });
    let others: Vec<_> = others.collect();
    fs::write("/t/film", mark("FILE", 64 << 20)).unwrap();
    // the old kind of memory that programs share. It stays when the last of them ends. The second one is a large
    // page of 2 MB (SHM_HUGETLB), and Linux says no where nobody keeps such pages for virtual machines
    for (kind, how) in [("IPCS", 0), ("HUGE", 0o4000 | 21 << 26)] {
        let left = mark(kind, 2 << 20);
        unsafe {
            let id = shmget(0, left.len(), 0o1600 | how);
            if id >= 0 {
                shmat(id, 0, 0).copy_from_nonoverlapping(left.as_ptr(), left.len());
            }
        }
    }
    sleep(Duration::from_secs(1));
    println!(
        "{} {} {}",
        heap.len(),
        few.len(),
        others.iter().filter(|x| x.is_ok()).count()
    );
}
