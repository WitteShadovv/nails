// The first program of the second start.   lock PROGRAM...
// It takes away from every later program, also from those with full rights, what could open a disk
// for writing or switch swap on. Then it becomes systemd.
//   lock hide DISK NUMBER   takes one part of a disk out of this running Linux, not off the disk
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/blkpg.h>
#include <linux/dm-ioctl.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/netlink.h>
#include <linux/nvme_ioctl.h>
#include <linux/seccomp.h>
#include <scsi/sg.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>

// stays beside systemd and closes every disk that appears later, like a stick
static void watch(int news) {
  char text[8193], file[300];
  sigset_t end; // all signals are held back from the start. Only the one that ends us may come
  sigemptyset(&end), sigaddset(&end, SIGTERM), sigprocmask(SIG_UNBLOCK, &end, 0);
  for (;;) {
    ssize_t n = recv(news, text, sizeof text - 1, 0);
    char *name = 0, disk = 0;
    text[n > 0 ? n : 0] = 0;
    for (char *p = text; p < text + n; p += strlen(p) + 1) {
      if (!strcmp(p, "SUBSYSTEM=block")) disk = 1;
      if (!strncmp(p, "DEVNAME=", 8)) name = p + 8;
    }
    if (!disk || !name || !strncmp(name, "loop", 4) || !strncmp(name, "ram", 3)) continue;
    snprintf(file, sizeof file, "/dev/%s", name);
    int f = open(file, O_RDONLY | O_NONBLOCK), yes = 1;
    if (f >= 0) ioctl(f, BLKROSET, &yes), close(f);
  }
}

// closed or open, parts of disks, mapped disks, raw commands to a disk
static const unsigned refused[] = {
    BLKROSET, BLKPG, BLKRRPART, DM_DEV_CREATE, DM_TABLE_LOAD, SG_IO,
    NVME_IOCTL_ADMIN_CMD, NVME_IOCTL_SUBMIT_IO, NVME_IOCTL_IO_CMD,
    NVME_IOCTL_ADMIN64_CMD, NVME_IOCTL_IO64_CMD, NVME_IOCTL_IO64_CMD_VEC};
enum { MANY = sizeof refused / sizeof *refused };
// the numbers of swapon and ioctl for programs of 64 and of 32 bits
static const unsigned kinds[][3] = {{AUDIT_ARCH_X86_64, 167, 16}, {AUDIT_ARCH_I386, 87, 54}};

// A seccomp filter. It stays with every program that is started later. The last two numbers of an
// IF say how many steps it jumps over when it fits and when not
static int lock(void) {
  struct sock_filter f[64];
  int n = 0;
#define DO(code, value) f[n++] = (struct sock_filter)BPF_STMT(code, value)
#define IF(value, yes, no) \
  f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, yes, no)
  for (int i = 0; i < 2; i++) {
    DO(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    IF(kinds[i][0], 0, MANY + 7); // not this kind: on to the next one
    DO(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    IF(kinds[i][1], MANY + 4, 0); // swapon
    IF(kinds[i][2], 0, MANY + 2); // anything but ioctl is allowed
    DO(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
    DO(BPF_ALU | BPF_AND | BPF_K, 0xffff); // kind and number, without the size
    for (int j = 0; j < MANY; j++) IF(refused[j] & 0xffff, MANY - j, 0);
    DO(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    DO(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
  }
  DO(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
  struct sock_fprog all = {n, f};
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &all);
}

int main(int argc, char **argv) {
  if (argc == 4 && !strcmp(argv[1], "hide")) { // Linux refuses it for a part that is in use
    struct blkpg_partition part = {.pno = atoi(argv[3])};
    struct blkpg_ioctl_arg a = {
        .op = BLKPG_DEL_PARTITION, .datalen = sizeof part, .data = &part};
    return ioctl(open(argv[2], O_RDONLY), BLKPG, &a) != 0;
  }
  struct sockaddr_nl from = {.nl_family = AF_NETLINK, .nl_groups = 1};
  int news = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
  if (bind(news, (void *)&from, sizeof from)) return 1;
  if (!fork()) watch(news);
  if (lock()) return 1; // Linux stops here then. No second system without the lock
  execv(argv[1], argv + 1);
  return 1;
}
