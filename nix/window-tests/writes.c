// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later
//
// writes [opens] OUT
//
// fatrace's part on btrfs, where fatrace sees nothing: the kernel refuses a
// mark on a whole filesystem that reports names (FAN_REPORT_FID) on a btrfs
// subvolume. This marks each local disk filesystem without names, so every
// write in any mount namespace shows, and prints it as `fatrace -t -t` does:
// seconds, program(pid), CW or W, path. Creations, deletions and renames do
// not show here; the walk sees them by their directory's change time.
//
// With `opens` it prints who opened what instead (O), once for each program
// and path: the walk shows that a file was read, and this shows by whom.

#define _GNU_SOURCE
#include <fcntl.h>
#include <mntent.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/time.h>
#include <unistd.h>

// Whether `program` with `path` comes for the first time. A full table takes
// every pair for new.
static int is_new(const char *program, const char *path) {
  enum { SLOTS = 1 << 18 };
  static uint64_t seen[SLOTS];
  uint64_t hash = 14695981039346656037u;
  for (const char *c = program; *c != '\0'; c++) hash = (hash ^ (uint8_t)*c) * 1099511628211u;
  hash = (hash ^ '/') * 1099511628211u;
  for (const char *c = path; *c != '\0'; c++) hash = (hash ^ (uint8_t)*c) * 1099511628211u;
  if (hash == 0) hash = 1;
  for (int step = 0; step < 64; step++) {
    uint64_t *slot = &seen[(hash + step) % SLOTS];
    if (*slot == hash) return 0;
    if (*slot != 0) continue;
    *slot = hash;
    return 1;
  }
  return 1;
}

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
  const char *what = event->mask & FAN_CLOSE_WRITE ? "CW" : "W";
  if (event->mask & FAN_OPEN) {
    if (!is_new(comm, path)) return;
    what = "O";
  }
  struct timeval now;
  gettimeofday(&now, NULL);
  fprintf(out, "%lld.%06ld %s(%d): %s %s\n", (long long)now.tv_sec,
          (long)now.tv_usec, comm, event->pid, what, path);
  fflush(out);
}

int main(int argc, char **argv) {
  int opens = argc == 3 && strcmp(argv[1], "opens") == 0;
  if (argc != 2 && !opens) return 2;
  uint64_t mask = opens ? FAN_OPEN | FAN_ONDIR : FAN_MODIFY | FAN_CLOSE_WRITE;
  FILE *out = fopen(argv[argc - 1], "we");
  FILE *mounts = setmntent("/proc/self/mounts", "re");
  int group = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_UNLIMITED_QUEUE,
                            O_RDONLY | O_LARGEFILE | O_CLOEXEC | O_NOATIME);
  if (out == NULL || mounts == NULL || group < 0) return 1;
  int marked = 0;
  for (struct mntent *m; (m = getmntent(mounts)) != NULL;) {
    if (strcmp(m->mnt_type, "btrfs") != 0 && strcmp(m->mnt_type, "ext4") != 0 &&
        strcmp(m->mnt_type, "xfs") != 0)
      continue;
    if (fanotify_mark(group, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, mask, AT_FDCWD,
                      m->mnt_dir) != 0) {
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
