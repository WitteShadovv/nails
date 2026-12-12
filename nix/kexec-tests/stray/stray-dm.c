/* SPDX-FileCopyrightText: 2025-2026 WitteShadovv
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The /init of the fence lane's stray-dm stop: as PID 1 of the cell's RAM
 * disk it loads device-mapper, makes one live device of its own ("stray",
 * eight sectors of the error target) through a control node it removes
 * again, then runs nails-init, kept as /init.nails, as the same PID 1. So
 * nails-init starts with a device-mapper device it did not make, which
 * invariant 6 must stop. Whatever fails here, nails-init still runs: the
 * cell then reaches no stop and fails.
 */
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define CONTROL "/stray-control"

struct request {
	struct dm_ioctl io;
	struct dm_target_spec spec;
	char params[8];
};

static void header(struct request *r, uint32_t targets)
{
	memset(r, 0, sizeof(*r));
	r->io.version[0] = DM_VERSION_MAJOR;
	r->io.version[1] = 0;
	r->io.version[2] = 0;
	r->io.data_size = sizeof(*r);
	r->io.data_start = sizeof(r->io);
	r->io.target_count = targets;
	strcpy(r->io.name, "stray");
}

static void make_stray(void)
{
	struct request r;
	int ko = open("/lib/modules/dm-mod.ko", O_RDONLY | O_CLOEXEC);

	if (ko >= 0) {
		syscall(SYS_finit_module, ko, "", 0);
		close(ko);
	}
	if (mknod(CONTROL, S_IFCHR | 0600, makedev(10, 236)) != 0)
		return;
	int fd = open(CONTROL, O_RDWR | O_CLOEXEC);
	unlink(CONTROL);
	if (fd < 0)
		return;
	header(&r, 0);
	if (ioctl(fd, DM_DEV_CREATE, &r) == 0) {
		header(&r, 1);
		r.spec.sector_start = 0;
		r.spec.length = 8;
		strcpy(r.spec.target_type, "error");
		if (ioctl(fd, DM_TABLE_LOAD, &r) == 0) {
			header(&r, 0);
			ioctl(fd, DM_DEV_SUSPEND, &r);
		}
	}
	close(fd);
}

int main(void)
{
	char *argv[] = { "/init", 0 };

	if (getpid() == 1)
		make_stray();
	execv("/init.nails", argv);
	return 1;
}
