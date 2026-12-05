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
    assert_eq!(size_of::<ProgAttach>(), 16);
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
