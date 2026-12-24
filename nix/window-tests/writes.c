// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later
//
// writes OUT
//
// fatrace's part on btrfs, where fatrace sees nothing: the kernel refuses a
// mark on a whole filesystem that reports names (FAN_REPORT_FID) on a btrfs
// subvolume. This marks each local disk filesystem without names, so every
// write in any mount namespace shows, and prints it as `fatrace -t -t` does:
// seconds, program(pid), CW or W, path. Creations, deletions and renames do
// not show here; the walk sees them by their directory's change time.

#define _GNU_SOURCE
#include <fcntl.h>
#include <mntent.h>
#include <stdio.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/time.h>
#include <unistd.h>

static void report(FILE *out, const struct fanotify_event_metadata *event) {
  char link[64], path[4096], comm[32] = "?";
  snprintf(link, sizeof link, "/proc/self/fd/%d", event->fd);
  ssize_t length = readlink(link, path, sizeof path - 1);
  if (length < 0) return;
  path[length] = '\0';
  snprintf(link, sizeof link, "/proc/%d/comm", event->pid);
  FILE *file = fopen(link, "re");
  if (file != NULL) {
    if (fgets(comm, sizeof comm, file) != NULL) comm[strcspn(comm, "\n")] = '\0';
    fclose(file);
  }
  struct timeval now;
  gettimeofday(&now, NULL);
  fprintf(out, "%lld.%06ld %s(%d): %s %s\n", (long long)now.tv_sec,
          (long)now.tv_usec, comm, event->pid,
          event->mask & FAN_CLOSE_WRITE ? "CW" : "W", path);
  fflush(out);
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  FILE *out = fopen(argv[1], "we");
  FILE *mounts = setmntent("/proc/self/mounts", "re");
  int group = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_UNLIMITED_QUEUE,
                            O_RDONLY | O_LARGEFILE | O_CLOEXEC | O_NOATIME);
  if (out == NULL || mounts == NULL || group < 0) return 1;
  int marked = 0;
  for (struct mntent *m; (m = getmntent(mounts)) != NULL;) {
    if (strcmp(m->mnt_type, "btrfs") != 0 && strcmp(m->mnt_type, "ext4") != 0 &&
        strcmp(m->mnt_type, "xfs") != 0)
      continue;
    if (fanotify_mark(group, FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                      FAN_MODIFY | FAN_CLOSE_WRITE, AT_FDCWD, m->mnt_dir) != 0) {
      perror(m->mnt_dir);
      return 1;
    }
    marked++;
  }
  endmntent(mounts);
  if (marked == 0) return 1;
  static char buffer[65536]
      __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));
  for (;;) {
    ssize_t length = read(group, buffer, sizeof buffer);
    if (length <= 0) return 1;
    struct fanotify_event_metadata *event = (void *)buffer;
    for (; FAN_EVENT_OK(event, length); event = FAN_EVENT_NEXT(event, length)) {
      if (event->fd < 0) continue;
      if (event->pid != getpid()) report(out, event);
      close(event->fd);
    }
  }
}
