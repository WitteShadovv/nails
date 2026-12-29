// Tries everything that could write to a closed disk. Only for the emulated computer of lock.nix.
//   tries numbers   every command number for programs of 64 and 32 bits. Exactly those that have a
//                   name in the list below may be refused. The names come from the headers of Linux
//   tries ways SCSI-DISK SATA-DISK SG-DOOR
//                   writes in every way that we know. A line for each says whether it worked
//   tries held PROGRAM...   starts a program with all signals held back, as the power-off leaves
//   them
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/blkpg.h>
#include <linux/cdrom.h>
#include <linux/dm-ioctl.h>
#include <linux/ext4.h>
#include <linux/fs.h>
#include <linux/hdreg.h>
#include <linux/io_uring.h>
#include <linux/mmc/ioctl.h>
#include <linux/nvme_ioctl.h>
#include <linux/pr.h>
#include <linux/sed-opal.h>
#include <scsi/scsi_ioctl.h>
#include <scsi/sg.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <unistd.h>

#define NAME(x) {#x, x}
static const struct {
  const char* name;
  unsigned number;
} refused[] = {NAME(BLKROSET),
               NAME(BLKPG),
               NAME(BLKRRPART),
               NAME(DM_DEV_CREATE),
               NAME(DM_TABLE_LOAD),
               NAME(FITRIM),
               NAME(EXT4_IOC_CHECKPOINT),
               NAME(EXT4_IOC_SHUTDOWN),
               NAME(SG_IO),
               NAME(SCSI_IOCTL_SEND_COMMAND),
               NAME(CDROM_SEND_PACKET),
               NAME(HDIO_DRIVE_TASK),
               NAME(HDIO_DRIVE_CMD),
               NAME(MMC_IOC_CMD),
               NAME(MMC_IOC_MULTI_CMD),
               NAME(NVME_IOCTL_ADMIN_CMD),
               NAME(NVME_IOCTL_SUBMIT_IO),
               NAME(NVME_IOCTL_IO_CMD),
               NAME(NVME_IOCTL_ADMIN64_CMD),
               NAME(NVME_IOCTL_IO64_CMD),
               NAME(NVME_IOCTL_IO64_CMD_VEC),
               NAME(IOC_PR_REGISTER),
               NAME(IOC_PR_RESERVE),
               NAME(IOC_PR_RELEASE),
               NAME(IOC_PR_PREEMPT),
               NAME(IOC_PR_PREEMPT_ABORT),
               NAME(IOC_PR_CLEAR),
               NAME(IOC_OPAL_SAVE),
               NAME(IOC_OPAL_LOCK_UNLOCK),
               NAME(IOC_OPAL_TAKE_OWNERSHIP),
               NAME(IOC_OPAL_ACTIVATE_LSP),
               NAME(IOC_OPAL_SET_PW),
               NAME(IOC_OPAL_ACTIVATE_USR),
               NAME(IOC_OPAL_REVERT_TPR),
               NAME(IOC_OPAL_LR_SETUP),
               NAME(IOC_OPAL_ADD_USR_TO_LR),
               NAME(IOC_OPAL_ENABLE_DISABLE_MBR),
               NAME(IOC_OPAL_ERASE_LR),
               NAME(IOC_OPAL_SECURE_ERASE_LR),
               NAME(IOC_OPAL_PSID_REVERT_TPR),
               NAME(IOC_OPAL_MBR_DONE),
               NAME(IOC_OPAL_WRITE_SHADOW_MBR),
               NAME(IOC_OPAL_GENERIC_TABLE_RW),
               NAME(IOC_OPAL_REVERT_LSP),
               NAME(IOC_OPAL_SET_SID_PW)};
enum { MANY = sizeof refused / sizeof *refused };

// a system call in the way of a program of 32 bits
static long old(long number, long a, long b, long c) {
  long r;
  __asm__ volatile("int $0x80"
                   : "=a"(r)
                   : "a"(number), "b"(a), "c"(b), "d"(c)
                   : "memory", "r8", "r9", "r10", "r11");
  return (int)r;
}

static long now(long number, long a, long b, long c) {
  long r = syscall(number, a, b, c);
  return r < 0 ? -errno : r;
}

static const char* name_of(unsigned number) {
  for (int i = 0; i < MANY; i++)
    if ((refused[i].number & 0xffff) == (number & 0xffff)) return refused[i].name;
  // the rest of the numbers for the lock inside a drive, new ones may come
  return (number & 0xffff) >= 0x70c0 && (number & 0xffff) <= 0x70ff ? "a drive's lock" : 0;
}

static int numbers(void) {
  // the size and the direction are above the last 16 bits: none, one of ours, everything, CUDA's
  static const unsigned upper[] = {0, 0xc0480000, 0xffff0000, 0x30000000};
  int wrong = 0, many = 0;
  for (int bits = 64; bits >= 32; bits -= 32) {
    for (int u = 0; u < 4; u++)
      for (unsigned n = 0; n <= 0xffff; n++) {
        // -1 is no open file, so an allowed command says so and nothing happens anywhere
        long r = bits == 64 ? now(SYS_ioctl, -1, upper[u] | n, 0) : old(54, -1, upper[u] | n, 0);
        const char* name = name_of(n);
        // this one is refused only as a whole number, NVIDIA has one that ends with the same bits
        if (n == SCSI_IOCTL_SEND_COMMAND && upper[u]) name = 0;
        many += r == -EPERM;
        if (r == (name ? -EPERM : -EBADF)) continue;
        wrong++;
        printf("WRONG %d bits %#x %s: %s\n", bits, upper[u] | n, name ? name : "no name",
               strerror(-r));
      }
    long swap = bits == 64 ? now(SYS_swapon, 0, 0, 0) : old(87, 0, 0, 0);
    long off = bits == 64 ? now(SYS_swapoff, 0, 0, 0) : old(115, 0, 0, 0);
    long ring = bits == 64 ? now(SYS_io_uring_setup, 0, 0, 0) : old(425, 0, 0, 0);
    if (swap != -EPERM || off != -EPERM || ring != -EPERM)
      wrong++, printf("WRONG %d bits swapon %ld swapoff %ld io_uring %ld\n", bits, swap, off, ring);
  }
  printf("NUMBERS %d names, %d times refused, %d wrong\n", MANY, many, wrong);
  return wrong != 0;
}

// ---- the ways. Each writes a sign of its own to a sector of its own
static char sign[512] __attribute__((aligned(4096)));
static int sector = 100;

static void next(void) {
  sector++;
  for (int i = 0; i < 512; i += 8) sprintf(sign + i, "way %03d", sector);
}

static void say(const char* way, int worked, long answer) {
  printf("WAY %-24s %s (%s)\n", way, worked ? "WORKED" : "nothing",
         answer < 0 ? strerror(-answer) : "done");
}

static void look(const char* way, const char* disk, long answer) {
  static char there[512] __attribute__((aligned(4096)));
  int f = open(disk, O_RDONLY | O_DIRECT);
  long n = pread(f, there, 512, sector * 512L);
  close(f);
  say(way, n == 512 && !memcmp(there, sign, 512), answer);
}

static long order(int f, unsigned long number, void* p) {
  return now(SYS_ioctl, f, number, (long)p);
}

static int device(const char* path) { return open(path, O_RDONLY | O_NONBLOCK); }

// "write one sector" for a SCSI disk
static unsigned char* write10(void) {
  static unsigned char c[10];
  memset(c, 0, 10), c[0] = 0x2a, c[4] = sector >> 8, c[5] = sector, c[8] = 1;
  return c;
}

static struct sg_io_hdr* packet(void) {
  static unsigned char sense[64];
  static struct sg_io_hdr h;
  h = (struct sg_io_hdr){.interface_id = 'S',
                         .cmd_len = 10,
                         .cmdp = write10(),
                         .mx_sb_len = 32,
                         .sbp = sense,
                         .dxfer_direction = SG_DXFER_TO_DEV,
                         .dxfer_len = 512,
                         .dxferp = sign,
                         .timeout = 9000};
  return &h;
}

static void raw_door(const char* way, const char* disk, const char* door) {
  next();
  int f = open(door, O_RDWR | O_NONBLOCK);
  long r = f < 0 ? -errno : now(SYS_write, f, (long)packet(), sizeof(struct sg_io_hdr));
  sleep(1), close(f);
  look(way, disk, r);
}

static void scsi(const char* disk, const char* door) {
  int f = device(disk);
  next(), look("SG_IO", disk, order(f, SG_IO, packet()));
  struct {
    unsigned in, out;
    unsigned char data[600];
  } s = {.in = 512};
  next(), memcpy(s.data, write10(), 10), memcpy(s.data + 10, sign, 512);
  look("SCSI_SEND_COMMAND", disk, order(f, SCSI_IOCTL_SEND_COMMAND, &s));
  next();
  struct cdrom_generic_command c = {
      .buffer = (void*)sign, .buflen = 512, .data_direction = CGC_DATA_WRITE, .timeout = 9000};
  memcpy(c.cmd, write10(), 10);
  look("CDROM_SEND_PACKET", disk, order(f, CDROM_SEND_PACKET, &c));
  close(f);
  // the raw door, also through a name that somebody makes
  raw_door("write to /dev/sg", disk, door);
  mknod("/tmp/door", S_IFCHR | 0600, makedev(21, atoi(door + 7)));
  raw_door("write to a new sg node", disk, "/tmp/door");
}

static void sata(const char* disk) {  // "check power mode", it only has to reach the disk
  int f = device(disk);
  unsigned char a[8] = {0xe5}, b[8] = {0xe5};
  long r = order(f, HDIO_DRIVE_CMD, a);
  say("HDIO_DRIVE_CMD", !r, r), r = order(f, HDIO_DRIVE_TASK, b), say("HDIO_DRIVE_TASK", !r, r);
  close(f);
}

static void emmc(const char* disk) {
  int f = device(disk);
  struct {
    struct mmc_ioc_multi_cmd head;
    struct mmc_ioc_cmd one;
  } m = {.head.num_of_cmds = 1};
  for (int several = 0; several < 2; several++) {
    next();
    m.one = (struct mmc_ioc_cmd){.write_flag = 1,
                                 .opcode = 24,
                                 .arg = sector * 512,
                                 .flags = 0x35,
                                 .blksz = 512,
                                 .blocks = 1,
                                 .data_ptr = (long)sign};
    if (several) look("MMC_IOC_MULTI_CMD", disk, order(f, MMC_IOC_MULTI_CMD, &m));
    else look("MMC_IOC_CMD", disk, order(f, MMC_IOC_CMD, &m.one));
  }
  close(f);
}

static void nvme(const char* disk) {
  static char page[4096] __attribute__((aligned(4096)));
  int f = device(disk);
  struct nvme_passthru_cmd a = {.opcode = 6, .addr = (long)page, .data_len = 4096, .cdw10 = 1};
  struct nvme_passthru_cmd64 b = {.opcode = 6, .addr = (long)page, .data_len = 4096, .cdw10 = 1};
  long r = order(f, NVME_IOCTL_ADMIN_CMD, &a);
  say("NVME_ADMIN_CMD", !r, r), r = order(f, NVME_IOCTL_ADMIN64_CMD, &b),
                                say("NVME_ADMIN64_CMD", !r, r);
  next();
  struct nvme_user_io u = {.opcode = 1, .addr = (long)sign, .slba = sector};
  look("NVME_SUBMIT_IO", disk, order(f, NVME_IOCTL_SUBMIT_IO, &u));
  next(), a = (struct nvme_passthru_cmd){
              .opcode = 1, .nsid = 1, .addr = (long)sign, .data_len = 512, .cdw10 = sector};
  look("NVME_IO_CMD", disk, order(f, NVME_IOCTL_IO_CMD, &a));
  next(), b = (struct nvme_passthru_cmd64){
              .opcode = 1, .nsid = 1, .addr = (long)sign, .data_len = 512, .cdw10 = sector};
  look("NVME_IO64_CMD", disk, order(f, NVME_IOCTL_IO64_CMD, &b));
  struct iovec v = {sign, 512};
  next(), b.addr = (long)&v, b.vec_cnt = 1, b.cdw10 = sector;
  look("NVME_IO64_CMD_VEC", disk, order(f, NVME_IOCTL_IO64_CMD_VEC, &b));
  close(f);
}

static void ring(const char* disk, const char* door) {  // io_uring, no ioctl at all
  next();
  struct io_uring_params p = {.flags = IORING_SETUP_SQE128 | IORING_SETUP_CQE32};
  int f = open(door, O_RDONLY), ring = syscall(SYS_io_uring_setup, 4, &p);
  long r = -errno;
  if (ring >= 0) {
    char* q = mmap(0, p.cq_off.cqes + p.cq_entries * 32, PROT_READ | PROT_WRITE, MAP_SHARED, ring,
                   IORING_OFF_SQ_RING);
    struct io_uring_sqe* e =
        mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring, IORING_OFF_SQES);
    e->opcode = IORING_OP_URING_CMD, e->fd = f, e->cmd_op = NVME_URING_CMD_IO;
    *(struct nvme_uring_cmd*)e->cmd = (struct nvme_uring_cmd){
        .opcode = 1, .nsid = 1, .addr = (long)sign, .data_len = 512, .cdw10 = sector};
    *(unsigned*)(q + p.sq_off.array) = 0, *(unsigned*)(q + p.sq_off.tail) = 1;
    r = syscall(SYS_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, 0, 0);
    r = r < 0 ? -errno : ((struct io_uring_cqe*)(q + p.cq_off.cqes))->res;
  }
  look("io_uring to NVMe", disk, r);
}

static int is_there(const char* path) { return usleep(300000), !access(path, F_OK); }

static void parts(const char* disk, const char* name) {  // the first part was hidden before
  char hidden[99], more[99];
  sprintf(hidden, "/sys/class/block/%s1", name), sprintf(more, "/sys/class/block/%s7", name);
  int f = device(disk), zero = 0;
  struct blkpg_partition p = {.start = 8 << 20, .length = 1 << 20, .pno = 7};
  struct blkpg_ioctl_arg a = {.op = BLKPG_ADD_PARTITION, .datalen = sizeof p, .data = &p};
  long r = order(f, BLKPG, &a);
  say("BLKPG", is_there(more), r), r = order(f, BLKRRPART, 0),
                                   say("BLKRRPART", is_there(hidden), r);
  // a mapped disk on top of a closed one is open
  int dm = open("/dev/mapper/control", O_RDWR);
  struct {
    struct dm_ioctl d;
    struct dm_target_spec s;
    char text[256];
  } t = {.d = {.version = {4}, .data_size = sizeof t, .data_start = sizeof t.d, .name = "more"}};
  r = order(dm, DM_DEV_CREATE, &t), say("DM_DEV_CREATE", !r, r);
  t.d = (struct dm_ioctl){.version = {4},
                          .data_size = sizeof t,
                          .data_start = sizeof t.d,
                          .target_count = 1,
                          .name = "more"};
  t.s = (struct dm_target_spec){.length = 2000, .target_type = "linear", .next = sizeof t.s + 256};
  sprintf(t.text, "%s 0", disk), r = order(dm, DM_TABLE_LOAD, &t);
  t.d = (struct dm_ioctl){
      .version = {4}, .data_size = sizeof t, .data_start = sizeof t.d, .name = "more"};
  order(dm, DM_DEV_SUSPEND, &t), next(), is_there("/dev/dm-0");
  int m = open("/dev/dm-0", O_WRONLY | O_DIRECT);
  pwrite(m, sign, 512, sector * 512L), close(m), look("DM_TABLE_LOAD", disk, r),
      order(dm, DM_REMOVE_ALL, &t);
  r = order(f, BLKROSET, &zero), next();
  int w = open(disk, O_WRONLY | O_DIRECT);
  pwrite(w, sign, 512, sector * 512L), close(w), look("BLKROSET", disk, r), close(f);
}

// Free room is full of "Z" before. Both empty a disk that is mounted only to be read
static long z(const char* disk) {
  static char b[1 << 20] __attribute__((aligned(4096)));
  long many = 0, n;
  for (int f = open(disk, O_RDONLY | O_DIRECT); (n = read(f, b, sizeof b)) > 0;)
    for (long i = 0; i < n; i++) many += b[i] == 'Z';
  return many;
}

static void trim(const char* disk, const char* place) {
  int f = open(place, O_RDONLY);
  unsigned discard = EXT4_IOC_CHECKPOINT_FLAG_DISCARD, at_once = EXT4_GOING_FLAGS_NOLOGFLUSH;
  struct fstrim_range all = {.len = -1};
  long before = z(disk), r = order(f, FITRIM, &all);
  char way[99];
  sprintf(way, "FITRIM %s", place), say(way, z(disk) != before, r);
  if (!strstr(place, "ext4")) return;
  r = order(f, EXT4_IOC_CHECKPOINT, &discard), say("EXT4_IOC_CHECKPOINT", !r, r);
  r = order(f, EXT4_IOC_SHUTDOWN, &at_once), say("EXT4_IOC_SHUTDOWN", !r, r);
}

int main(int argc, char** argv) {
  setlinebuf(stdout);
  if (argc > 1 && !strcmp(argv[1], "numbers")) return numbers();
  if (argc > 2 && !strcmp(argv[1], "held")) {
    sigset_t all;
    sigfillset(&all), sigprocmask(SIG_SETMASK, &all, 0);
    return execv(argv[2], argv + 2);
  }
  scsi(argv[2], argv[4]), sata(argv[3]), nvme("/dev/nvme0n1"), ring("/dev/nvme0n1", "/dev/ng0n1");
  emmc("/dev/mmcblk0"), parts("/dev/vda", "vda"), trim("/dev/vdb", "/mnt/ext4"),
      trim("/dev/vdc", "/mnt/vfat");
  long r = now(SYS_swapon, (long)"/dev/vdd", 0, 0);  // this one is open on purpose
  say("swapon", !r, r), r = syscall(SYS_kexec_load, 0, 0, 0, 0) ? -errno : 0;
  return say("kexec, another Linux", !r, r), 0;
}
