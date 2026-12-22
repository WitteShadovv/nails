// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn a_request_is_laid_out_as_the_kernel_reads_it() {
    let buf = DmBuf::new();
    assert_eq!(buf.header.version, [4, 0, 0]);
    assert_eq!(buf.header.data_start as usize, DM_HEADER);
    assert_eq!(size_of::<DmBuf>(), DM_HEADER + DM_DATA);
    assert_eq!(offset_of!(DmBuf, data), DM_HEADER);
    // _IOWR(0xfd, 12, struct dm_ioctl), struct dm_ioctl being 312 bytes.
    assert_eq!(opcode::read_write::<DmIoctl>(0xfd, 12), 0xC138_FD0C);
}

#[test]
fn zeroing_clears_every_byte() {
    let mut bytes = *b"key material";
    zero(&mut bytes);
    assert_eq!(bytes, [0; 12]);
}

#[test]
fn bpf_attributes_have_the_kernel_s_layout() {
    assert_eq!(offset_of!(ProgLoad, insns), 8);
    assert_eq!(offset_of!(ProgLoad, license), 16);
    assert_eq!(offset_of!(ProgLoad, log_buf), 32);
    assert_eq!(offset_of!(ProgLoad, prog_name), 48);
    assert_eq!(offset_of!(ProgAttach, attach_flags), 12);
    assert_eq!(size_of::<crate::program::Insn>(), 8);
    assert_eq!(size_of::<ProgLoad>(), 64);
    assert_eq!(offset_of!(ProgAttach, replace_bpf_fd), 16);
    assert_eq!(size_of::<ProgAttach>(), 24);
    assert_eq!(offset_of!(ProgQuery, prog_ids), 16);
    assert_eq!(offset_of!(ProgQuery, prog_cnt), 24);
    assert_eq!(size_of::<ProgQuery>(), 32);
    assert_eq!(size_of::<ProgById>(), 16);
}

#[test]
fn the_nvme_admin_command_is_laid_out_as_the_kernel_reads_it() {
    assert_eq!(size_of::<NvmeAdmin>(), 72);
    assert_eq!(offset_of!(NvmeAdmin, addr), 24);
    assert_eq!(offset_of!(NvmeAdmin, data_len), 36);
    assert_eq!(offset_of!(NvmeAdmin, cdw10), 40);
    assert_eq!(offset_of!(NvmeAdmin, result), 68);
    // _IOWR('N', 0x41, struct nvme_admin_cmd), as nvme_ioctl.h defines it.
    assert_eq!(opcode::read_write::<NvmeAdmin>(b'N', 0x41), 0xC048_4E41);
    assert_eq!(NVME_IDENTIFY, 0x06);
}

#[test]
fn a_device_that_is_no_nvme_controller_answers_identify_with_its_error() {
    // /dev/null has no ioctl: the kernel's own error, not a page.
    let null = rustix::fs::open("/dev/null", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
        .expect("/dev/null");
    let error = nvme_identify_controller(null.as_fd()).expect_err("no controller");
    assert_eq!(error.raw_os_error(), Some(libc::ENOTTY), "{error}");
}

#[test]
fn the_clock_s_time_is_laid_out_as_the_kernel_writes_it() {
    assert_eq!((size_of::<RtcTime>(), align_of::<RtcTime>()), (36, 4));
    // _IOR('p', 0x09, struct rtc_time), as rtc.h defines RTC_RD_TIME.
    assert_eq!(RTC_RD_TIME, 0x8024_7009);
}

#[test]
fn a_device_that_is_no_clock_answers_the_clock_s_read_with_its_error() {
    // /dev/null has no ioctl: the kernel's own error, not a time.
    let null = rustix::fs::open("/dev/null", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
        .expect("/dev/null");
    let error = rtc_read_time(null.as_fd()).expect_err("no clock");
    assert_eq!(error.raw_os_error(), Some(libc::ENOTTY), "{error}");
}

#[test]
fn a_user_without_the_right_cannot_empty_the_kernel_log() {
    // Root would empty the log of the machine the tests run on.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let error = clear_kernel_log().expect_err("not allowed");
    assert_eq!(error.raw_os_error(), Some(libc::EPERM), "{error}");
}

#[test]
fn sigterm_blocked_on_its_thread_and_a_wait_with_none_coming_times_out() {
    // On a thread of its own, so the test's thread keeps its mask.
    std::thread::spawn(|| {
        let blocked = || {
            let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
            let mask = status.lines().find_map(|l| l.strip_prefix("SigBlk:")).unwrap();
            u64::from_str_radix(mask.trim(), 16).unwrap() & (1 << (libc::SIGTERM - 1)) != 0
        };
        assert!(!blocked());
        block_term().unwrap();
        assert!(blocked());
        let start = std::time::Instant::now();
        assert!(!wait_term(std::time::Duration::from_millis(20)).unwrap());
        assert!(start.elapsed() >= std::time::Duration::from_millis(20));
    })
    .join()
    .unwrap();
}
