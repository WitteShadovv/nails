/* SPDX-FileCopyrightText: 2025-2026 WitteShadovv
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * A stand-in for nails-init in the kexec harness's own test: as PID 1 it
 * prints one line and powers off at once, touching no disk; run any other
 * way it exits 2. It shows that the harness boots a cell's kernel and
 * initrd, watches every drive from the first instruction and reads the
 * window at the power-off, before the real nails-init exists.
 */
#include <stdio.h>
#include <sys/reboot.h>
#include <unistd.h>

int main(void)
{
	if (getpid() != 1) {
		fputs("nails-init stub: not PID 1\n", stderr);
		return 2;
	}
	puts("nails-init stub: power off");
	fflush(stdout);
	reboot(RB_POWER_OFF);
	for (;;)
		pause();
}
