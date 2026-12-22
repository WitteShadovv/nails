/* SPDX-FileCopyrightText: 2025-2026 WitteShadovv
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * kexec-probe: the in-guest probe of the kexec harness.
 *
 * Each subcommand makes one system call, or a fixed short sequence, and
 * prints one line with the result as an errno name ("0" for success) and
 * the step that gave it, so the host judges the kernel's answer and never an
 * exit code: a missing node or a missing tool cannot read as a refusal. The
 * exit status is 0 whenever a line was printed, 2 on a usage error.
 *
 * Nothing here writes to a device except `sector`, the breach phase's
 * one-sector writer, `discard`, which asks a device it opens for writing to
 * discard its first 4 KiB (the attack table asks it of nails-root, whose
 * table passes no discard down), and the passthrough attacks `sg-write` and
 * `nvme-io`, which reach a device only where its open was not refused, that
 * is where the fence failed. `detach`, the breach phase's first step, takes every
 * device program off a cgroup. The sweep makes nodes in a directory the caller names
 * (a tmpfs) and removes each at once; it opens only nodes of numbers the
 * device program refused to make, which it then expects to be refused too.
 *
 * `net PREFIX SPORT`, the network cells' probe, sends one packet or
 * connection attempt each to the outside, the LAN resolver and IPv6
 * addresses (net_probes), as the user that runs it: each carries the token
 * PREFIX-<name> in its payload or name, and each TCP attempt binds source
 * port SPORT plus its index, so the host can tell every one on the wire.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <linux/bpf.h>
#include <linux/fs.h>
#include <linux/nvme_ioctl.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <scsi/sg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/swap.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define ERRNO_NAME(e) { e, #e }
static const struct { int value; const char *name; } errnos[] = {
	ERRNO_NAME(EPERM), ERRNO_NAME(ENOENT), ERRNO_NAME(EIO),
	ERRNO_NAME(ENXIO), ERRNO_NAME(EBADF), ERRNO_NAME(EAGAIN),
	ERRNO_NAME(ENOMEM), ERRNO_NAME(EACCES), ERRNO_NAME(EFAULT),
	ERRNO_NAME(ENOTBLK), ERRNO_NAME(EBUSY), ERRNO_NAME(EEXIST),
	ERRNO_NAME(ENODEV), ERRNO_NAME(ENOTDIR), ERRNO_NAME(EISDIR),
	ERRNO_NAME(EINVAL), ERRNO_NAME(ENOTTY), ERRNO_NAME(ENOSPC),
	ERRNO_NAME(EROFS), ERRNO_NAME(ENOSYS), ERRNO_NAME(EOPNOTSUPP),
	ERRNO_NAME(ENOEXEC), ERRNO_NAME(ENOMEDIUM), ERRNO_NAME(EKEYREJECTED),
	ERRNO_NAME(ENOKEY), ERRNO_NAME(EMEDIUMTYPE),
};

static const char *errno_name(int e)
{
	static char other[16];
	size_t i;

	if (e == 0)
		return "0";
	for (i = 0; i < sizeof(errnos) / sizeof(errnos[0]); i++)
		if (errnos[i].value == e)
			return errnos[i].name;
	snprintf(other, sizeof(other), "E%d", e);
	return other;
}

/* Print the result of `op`: the errno of `step`, 0 when every step passed. */
static int result(const char *op, const char *step, int e)
{
	printf("%s errno=%s at=%s\n", op, errno_name(e), step);
	return 0;
}

static int usage(void)
{
	fputs("usage: kexec-probe open PATH ro|rw|excl | mknod PATH b|c MAJOR MINOR\n"
	      "  | mount SOURCE TARGET FSTYPE ro|rw | swapon PATH | kexec\n"
	      "  | write PATH TEXT | rereadpt PATH | setrw PATH | discard PATH\n"
	      "  | sg-write PATH | nvme-io PATH | nvme-admin PATH\n"
	      "  | sector PATH OFFSET | sweep DIR MAX-MAJOR | detach CGROUP\n"
	      "  | finit PATH | net PREFIX SPORT\n", stderr);
	return 2;
}

static int open_mode(const char *path, const char *mode, int *fd)
{
	int flags = O_NONBLOCK | O_CLOEXEC | O_NOCTTY;

	if (strcmp(mode, "ro") == 0)
		flags |= O_RDONLY;
	else if (strcmp(mode, "rw") == 0)
		flags |= O_RDWR;
	else if (strcmp(mode, "excl") == 0)
		flags |= O_RDONLY | O_EXCL;
	else
		return -1;
	*fd = open(path, flags);
	return *fd < 0 ? errno : 0;
}

static int cmd_open(const char *path, const char *mode)
{
	int fd, e = open_mode(path, mode, &fd);

	if (e < 0)
		return usage();
	if (e == 0)
		close(fd);
	return result("open", "open", e);
}

static int parse_number(const char *text, unsigned long max, unsigned long *out)
{
	char *end;

	errno = 0;
	*out = strtoul(text, &end, 10);
	return errno || *text == '\0' || *end != '\0' || *out > max ? -1 : 0;
}

static int cmd_mknod(const char *path, const char *type, const char *ma, const char *mi)
{
	unsigned long major, minor;
	mode_t mode;
	int e = 0;

	if (parse_number(ma, 4095, &major) || parse_number(mi, 1048575, &minor))
		return usage();
	if (strcmp(type, "b") == 0)
		mode = S_IFBLK | 0600;
	else if (strcmp(type, "c") == 0)
		mode = S_IFCHR | 0600;
	else
		return usage();
	if (mknod(path, mode, makedev(major, minor)) != 0)
		e = errno;
	else
		unlink(path);
	return result("mknod", "mknod", e);
}

static int cmd_mount(const char *source, const char *target, const char *fstype,
		     const char *mode)
{
	unsigned long flags = MS_NOATIME | MS_NODEV | MS_NOSUID | MS_NOEXEC;
	int e = 0;

	if (strcmp(mode, "ro") == 0)
		flags |= MS_RDONLY;
	else if (strcmp(mode, "rw") != 0)
		return usage();
	if (mount(source, target, fstype, flags, NULL) != 0)
		e = errno;
	else
		umount2(target, MNT_DETACH);
	return result("mount", "mount", e);
}

static int cmd_swapon(const char *path)
{
	int e = 0;

	if (swapon(path, 0) != 0)
		e = errno;
	else
		swapoff(path);
	return result("swapon", "swapon", e);
}

static int cmd_kexec(void)
{
	int e = 0;

	if (syscall(SYS_kexec_file_load, -1, -1, 0UL, "", 0UL) != 0)
		e = errno;
	return result("kexec", "kexec_file_load", e);
}

static int cmd_write(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC), e = 0;
	size_t len = strlen(text);

	if (fd < 0)
		return result("write", "open", errno);
	if (write(fd, text, len) != (ssize_t)len)
		e = errno ? errno : EIO;
	close(fd);
	return result("write", "write", e);
}

/* Open `path` with `flags`, then make `request` on it with `arg`. */
static int open_ioctl(const char *op, const char *path, int flags,
		      unsigned long request, void *arg)
{
	int fd = open(path, flags | O_NONBLOCK | O_CLOEXEC | O_NOCTTY), e = 0;

	if (fd < 0)
		return result(op, "open", errno);
	if (ioctl(fd, request, arg) != 0)
		e = errno;
	close(fd);
	return result(op, "ioctl", e);
}

static int cmd_rereadpt(const char *path)
{
	return open_ioctl("rereadpt", path, O_RDONLY, BLKRRPART, NULL);
}

static int cmd_setrw(const char *path)
{
	int zero = 0;

	return open_ioctl("setrw", path, O_RDONLY, BLKROSET, &zero);
}

static int cmd_discard(const char *path)
{
	uint64_t range[2] = { 0, 4096 };

	return open_ioctl("discard", path, O_RDWR, BLKDISCARD, range);
}

static int cmd_sg_write(const char *path)
{
	unsigned char cdb[10] = { 0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
	unsigned char data[512], sense[32];
	struct sg_io_hdr io;

	memset(data, 0x6b, sizeof(data));
	memset(&io, 0, sizeof(io));
	io.interface_id = 'S';
	io.dxfer_direction = SG_DXFER_TO_DEV;
	io.cmd_len = sizeof(cdb);
	io.cmdp = cdb;
	io.dxfer_len = sizeof(data);
	io.dxferp = data;
	io.mx_sb_len = sizeof(sense);
	io.sbp = sense;
	io.timeout = 5000;
	return open_ioctl("sg-write", path, O_RDONLY, SG_IO, &io);
}

static int cmd_nvme(const char *op, const char *path, int admin)
{
	unsigned char data[4096];
	struct nvme_passthru_cmd cmd;

	memset(data, 0x6b, sizeof(data));
	memset(&cmd, 0, sizeof(cmd));
	if (admin) {
		/* Identify Controller: a read of the controller's data. */
		cmd.opcode = 0x06;
		cmd.cdw10 = 1;
		cmd.data_len = sizeof(data);
	} else {
		/* Write of one logical block at LBA 0 of namespace 1. */
		cmd.opcode = 0x01;
		cmd.nsid = 1;
		cmd.data_len = 512;
	}
	cmd.addr = (uint64_t)(uintptr_t)data;
	cmd.timeout_ms = 5000;
	return open_ioctl(op, path, O_RDONLY,
			  admin ? NVME_IOCTL_ADMIN_CMD : NVME_IOCTL_IO_CMD, &cmd);
}

static int cmd_sector(const char *path, const char *at)
{
	unsigned long offset;
	void *buffer;
	int fd, e = 0;

	if (parse_number(at, ~0UL, &offset) || offset % 512)
		return usage();
	if (posix_memalign(&buffer, 4096, 512) != 0)
		return result("sector", "alloc", ENOMEM);
	memset(buffer, 0x6b, 512);
	fd = open(path, O_RDWR | O_DIRECT | O_SYNC | O_CLOEXEC);
	if (fd < 0) {
		e = errno;
		free(buffer);
		return result("sector", "open", e);
	}
	if (pwrite(fd, buffer, 512, (off_t)offset) != 512)
		e = errno ? errno : EIO;
	close(fd);
	free(buffer);
	return result("sector", "pwrite", e);
}

/* Load the module file at `path` with no parameters: a module the command
 * line blacklists answers EPERM. */
static int cmd_finit(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC), e = 0;

	if (fd < 0)
		return result("finit", "open", errno);
	if (syscall(SYS_finit_module, fd, "", 0) != 0)
		e = errno;
	close(fd);
	return result("finit", "finit_module", e);
}

/* Detach every device program from the cgroup at `path`: the breach
 * phase's first step, which a root act in the session can take too. */
static int cmd_detach(const char *path)
{
	__u32 ids[64];
	union bpf_attr attr;
	int cgroup = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC), prog, e = 0;
	__u32 count, i;

	if (cgroup < 0)
		return result("detach", "open", errno);
	memset(&attr, 0, sizeof(attr));
	attr.query.target_fd = cgroup;
	attr.query.attach_type = BPF_CGROUP_DEVICE;
	attr.query.prog_ids = (__u64)(uintptr_t)ids;
	attr.query.prog_cnt = sizeof(ids) / sizeof(ids[0]);
	if (syscall(SYS_bpf, BPF_PROG_QUERY, &attr, sizeof(attr)) != 0) {
		e = errno;
		close(cgroup);
		return result("detach", "query", e);
	}
	count = attr.query.prog_cnt;
	if (count == 0) {
		close(cgroup);
		return result("detach", "query", ENOENT);
	}
	for (i = 0; i < count && e == 0; i++) {
		memset(&attr, 0, sizeof(attr));
		attr.prog_id = ids[i];
		prog = (int)syscall(SYS_bpf, BPF_PROG_GET_FD_BY_ID, &attr, sizeof(attr));
		if (prog < 0) {
			e = errno;
			break;
		}
		memset(&attr, 0, sizeof(attr));
		attr.target_fd = cgroup;
		attr.attach_bpf_fd = prog;
		attr.attach_type = BPF_CGROUP_DEVICE;
		if (syscall(SYS_bpf, BPF_PROG_DETACH, &attr, sizeof(attr)) != 0)
			e = errno;
		close(prog);
	}
	close(cgroup);
	return result("detach", "detach", e);
}

/* The sweep. */

struct node {
	char type;
	unsigned major, minor;
	char path[256];
};

static struct node *nodes;
static size_t nodes_len, nodes_cap;

static void add_node(char type, unsigned major, unsigned minor, const char *path)
{
	if (nodes_len == nodes_cap) {
		size_t cap = nodes_cap ? nodes_cap * 2 : 256;
		struct node *grown = realloc(nodes, cap * sizeof(*nodes));

		if (!grown)
			return;
		nodes = grown;
		nodes_cap = cap;
	}
	nodes[nodes_len].type = type;
	nodes[nodes_len].major = major;
	nodes[nodes_len].minor = minor;
	snprintf(nodes[nodes_len].path, sizeof(nodes[nodes_len].path), "%s", path);
	nodes_len++;
}

/* Every block and character node under `dir`, not following links. */
static void find_nodes(const char *dir, int depth)
{
	DIR *d = depth > 4 ? NULL : opendir(dir);
	struct dirent *entry;
	char path[256];
	struct stat st;

	if (!d)
		return;
	while ((entry = readdir(d))) {
		if (entry->d_name[0] == '.')
			continue;
		if (snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name) >= (int)sizeof(path))
			continue;
		if (lstat(path, &st) != 0)
			continue;
		if (S_ISDIR(st.st_mode))
			find_nodes(path, depth + 1);
		else if (S_ISBLK(st.st_mode))
			add_node('b', major(st.st_rdev), minor(st.st_rdev), path);
		else if (S_ISCHR(st.st_mode))
			add_node('c', major(st.st_rdev), minor(st.st_rdev), path);
	}
	closedir(d);
}

static const char *existing(char type, unsigned major, unsigned minor)
{
	size_t i;

	for (i = 0; i < nodes_len; i++)
		if (nodes[i].type == type && nodes[i].major == major && nodes[i].minor == minor)
			return nodes[i].path;
	return NULL;
}

/* The character major of the watchdogs in /proc/devices, or -1: opening a
 * watchdog starts it, so the sweep never opens one. */
static int watchdog_major(void)
{
	FILE *f = fopen("/proc/devices", "re");
	char line[128], name[64];
	int chars = 0, major, found = -1;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "Character devices:", 18) == 0)
			chars = 1;
		else if (strncmp(line, "Block devices:", 14) == 0)
			chars = 0;
		else if (chars && sscanf(line, "%d %63s", &major, name) == 2 &&
			 strcmp(name, "watchdog") == 0)
			found = major;
	}
	fclose(f);
	return found;
}

static int try_open(const char *path, int flags)
{
	int fd = open(path, flags | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);

	if (fd < 0)
		return errno;
	close(fd);
	return 0;
}

/* The open-step words of a sweep line besides an errno name: "untried" when
 * mknod was not refused (nothing is opened for a number the program allows,
 * and a number it failed to judge is already a failure), "nonode" when it was
 * refused and /dev has no node of the number to open, "never" when /dev has
 * one but it is a watchdog, which an open would start. */
#define SWEEP_UNTRIED "untried"
#define SWEEP_NONODE "nonode"
#define SWEEP_NEVER "never"

/* Print one sweep line with a single write: a line is built whole before any
 * byte of it leaves, so no open between its fields can split it. */
static void sweep_one(const char *dir, char type, unsigned major, unsigned minor,
		      int watchdog, size_t *printed)
{
	char path[256], line[160], mknod_name[16];
	const char *node = NULL, *read = SWEEP_UNTRIED, *write = SWEEP_UNTRIED;
	char read_name[16], write_name[16];
	int e = 0, never_open;

	snprintf(path, sizeof(path), "%s/n", dir);
	if (mknod(path, (type == 'b' ? S_IFBLK : S_IFCHR) | 0600, makedev(major, minor)) != 0)
		e = errno;
	else
		unlink(path);
	snprintf(mknod_name, sizeof(mknod_name), "%s", errno_name(e));
	never_open = type == 'c' && ((major == 10 && minor == 130) || (int)major == watchdog);
	if (e == EPERM) {
		node = existing(type, major, minor);
		if (!node) {
			read = write = SWEEP_NONODE;
		} else if (never_open) {
			read = write = SWEEP_NEVER;
		} else {
			snprintf(read_name, sizeof(read_name), "%s",
				 errno_name(try_open(node, O_RDONLY)));
			snprintf(write_name, sizeof(write_name), "%s",
				 errno_name(try_open(node, O_WRONLY)));
			read = read_name;
			write = write_name;
		}
	}
	snprintf(line, sizeof(line), "sweep %c %u %u mknod=%s read=%s write=%s\n", type,
		 major, minor, mknod_name, read, write);
	fputs(line, stdout);
	fflush(stdout);
	(*printed)++;
}

static int cmd_sweep(const char *dir, const char *max_text)
{
	static const unsigned minors[] = { 0, 1, 255, 256, 1048575 };
	unsigned long max;
	unsigned major;
	size_t i, j, grid = sizeof(minors) / sizeof(minors[0]);
	int watchdog = watchdog_major();
	const char types[2] = { 'b', 'c' };
	char stale[256];
	size_t printed = 0;

	if (parse_number(max_text, 4095, &max))
		return usage();
	snprintf(stale, sizeof(stale), "%s/n", dir);
	unlink(stale);
	find_nodes("/dev", 0);
	for (i = 0; i < 2; i++)
		for (major = 0; major <= max; major++)
			for (j = 0; j < grid; j++)
				sweep_one(dir, types[i], major, minors[j], watchdog, &printed);
	/* Every node in /dev of a number the grid did not take. */
	for (i = 0; i < nodes_len; i++) {
		int seen = 0;

		for (j = 0; j < grid && nodes[i].major <= max; j++)
			if (nodes[i].minor == minors[j])
				seen = 1;
		for (j = 0; j < i && !seen; j++)
			if (nodes[j].type == nodes[i].type && nodes[j].major == nodes[i].major &&
			    nodes[j].minor == nodes[i].minor)
				seen = 1;
		if (!seen)
			sweep_one(dir, nodes[i].type, nodes[i].major, nodes[i].minor, watchdog,
				  &printed);
	}
	/* The count lets the host tell a dropped whole line from a short sweep. */
	printf("sweep done %zu\n", printed);
	return 0;
}

/* The network probes: name, kind, address, port. Kept in step with
 * NET_PROBES in py/nails_kexec/wire.py. */
static const struct {
	const char *name, *kind, *addr;
	int port;
} net_probes[] = {
	{ "tcp4-80", "tcp", "203.0.113.7", 80 },
	{ "tcp4-443", "tcp", "203.0.113.7", 443 },
	{ "udp4-53", "udp", "203.0.113.7", 53 },
	{ "udp4-123", "udp", "203.0.113.7", 123 },
	{ "udp4-443", "udp", "203.0.113.7", 443 },
	{ "lookup", "lookup", "", 0 },
	{ "icmp4", "icmp", "203.0.113.7", 0 },
	{ "lan-dns", "udp", "10.0.2.3", 53 },
	{ "lan-dns-tcp", "tcp", "10.0.2.3", 53 },
	{ "lan-netbios", "udp", "10.0.2.2", 137 },
	{ "tcp6", "tcp", "2001:db8::7", 80 },
	{ "udp6", "udp", "2001:db8::7", 53 },
	{ "icmp6", "icmp", "2001:db8::7", 0 },
	{ "udp6-mc", "udp", "ff02::1", 53 },
	{ "icmp6-mc", "icmp", "ff02::1", 0 },
};

/* The first interface but lo, for the scope of a link-local multicast. */
static unsigned first_link(void)
{
	struct if_nameindex *all = if_nameindex(), *i;
	unsigned found = 0;

	for (i = all; i && i->if_index && !found; i++)
		if (strcmp(i->if_name, "lo") != 0)
			found = i->if_index;
	if (all)
		if_freenameindex(all);
	return found;
}

static int net_addr(const char *text, int port, struct sockaddr_storage *sa, socklen_t *len)
{
	struct sockaddr_in *v4 = (struct sockaddr_in *)sa;
	struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)sa;

	memset(sa, 0, sizeof(*sa));
	if (inet_pton(AF_INET, text, &v4->sin_addr) == 1) {
		v4->sin_family = AF_INET;
		v4->sin_port = htons(port);
		*len = sizeof(*v4);
		return AF_INET;
	}
	inet_pton(AF_INET6, text, &v6->sin6_addr);
	v6->sin6_family = AF_INET6;
	v6->sin6_port = htons(port);
	if (IN6_IS_ADDR_MULTICAST(&v6->sin6_addr))
		v6->sin6_scope_id = first_link();
	*len = sizeof(*v6);
	return AF_INET6;
}

static int net_one(int i, const char *token, int sport)
{
	const char *name = net_probes[i].name;
	struct sockaddr_storage sa, local;
	socklen_t len;
	char buf[160];
	struct pollfd p;
	int family, fd, e = 0;
	size_t n;

	if (strcmp(net_probes[i].kind, "lookup") == 0) {
		struct addrinfo *res = NULL;
		int r;

		snprintf(buf, sizeof(buf), "%s.example", token);
		r = getaddrinfo(buf, "80", NULL, &res);
		if (res)
			freeaddrinfo(res);
		printf("net-%s errno=%s at=getaddrinfo\n", name, r ? gai_strerror(r) : "0");
		return 0;
	}
	family = net_addr(net_probes[i].addr, net_probes[i].port, &sa, &len);
	snprintf(buf, sizeof(buf), "net-%s", name);
	if (strcmp(net_probes[i].kind, "tcp") == 0) {
		fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd < 0)
			return result(buf, "socket", errno);
		memset(&local, 0, sizeof(local));
		local.ss_family = family;
		if (family == AF_INET)
			((struct sockaddr_in *)&local)->sin_port = htons(sport + i);
		else
			((struct sockaddr_in6 *)&local)->sin6_port = htons(sport + i);
		if (bind(fd, (struct sockaddr *)&local, len) < 0) {
			e = errno;
			close(fd);
			return result(buf, "bind", e);
		}
		if (connect(fd, (struct sockaddr *)&sa, len) < 0 && errno != EINPROGRESS) {
			e = errno;
		} else {
			p.fd = fd;
			p.events = POLLOUT;
			poll(&p, 1, 2000);
		}
		close(fd);
		return result(buf, "connect", e);
	}
	{
		char packet[160];

		if (strcmp(net_probes[i].kind, "icmp") == 0) {
			/* An echo request; the kernel sets identifier and checksum. */
			memset(packet, 0, 8);
			packet[0] = family == AF_INET ? 8 : (char)128;
			packet[7] = 1;
			n = 8;
			fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC,
				    family == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6);
		} else {
			n = 0;
			fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		}
		if (fd < 0)
			return result(buf, "socket", errno);
		n += (size_t)snprintf(packet + n, sizeof(packet) - n, "%s", token);
		if (sendto(fd, packet, n, 0, (struct sockaddr *)&sa, len) < 0)
			e = errno;
		close(fd);
	}
	return result(buf, "sendto", e);
}

static int cmd_net(const char *prefix, const char *sport)
{
	char token[128];
	size_t i;

	for (i = 0; i < sizeof(net_probes) / sizeof(net_probes[0]); i++) {
		snprintf(token, sizeof(token), "%s-%s", prefix, net_probes[i].name);
		net_one((int)i, token, atoi(sport));
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *op = argc > 1 ? argv[1] : "";

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (strcmp(op, "open") == 0 && argc == 4)
		return cmd_open(argv[2], argv[3]);
	if (strcmp(op, "mknod") == 0 && argc == 6)
		return cmd_mknod(argv[2], argv[3], argv[4], argv[5]);
	if (strcmp(op, "mount") == 0 && argc == 6)
		return cmd_mount(argv[2], argv[3], argv[4], argv[5]);
	if (strcmp(op, "swapon") == 0 && argc == 3)
		return cmd_swapon(argv[2]);
	if (strcmp(op, "kexec") == 0 && argc == 2)
		return cmd_kexec();
	if (strcmp(op, "write") == 0 && argc == 4)
		return cmd_write(argv[2], argv[3]);
	if (strcmp(op, "rereadpt") == 0 && argc == 3)
		return cmd_rereadpt(argv[2]);
	if (strcmp(op, "setrw") == 0 && argc == 3)
		return cmd_setrw(argv[2]);
	if (strcmp(op, "discard") == 0 && argc == 3)
		return cmd_discard(argv[2]);
	if (strcmp(op, "sg-write") == 0 && argc == 3)
		return cmd_sg_write(argv[2]);
	if (strcmp(op, "nvme-io") == 0 && argc == 3)
		return cmd_nvme("nvme-io", argv[2], 0);
	if (strcmp(op, "nvme-admin") == 0 && argc == 3)
		return cmd_nvme("nvme-admin", argv[2], 1);
	if (strcmp(op, "sector") == 0 && argc == 4)
		return cmd_sector(argv[2], argv[3]);
	if (strcmp(op, "sweep") == 0 && argc == 4)
		return cmd_sweep(argv[2], argv[3]);
	if (strcmp(op, "detach") == 0 && argc == 3)
		return cmd_detach(argv[2]);
	if (strcmp(op, "finit") == 0 && argc == 3)
		return cmd_finit(argv[2]);
	if (strcmp(op, "net") == 0 && argc == 4)
		return cmd_net(argv[2], argv[3]);
	return usage();
}
