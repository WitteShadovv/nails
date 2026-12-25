// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later
//
// attach SECONDS
//
// What a program of the operator's own account can do to the window while it
// starts: for SECONDS it looks at the newest process ids without a pause, and
// on every process called `session` (the window) or `nails` (its fork before
// the exec) it tries ptrace(PTRACE_SEIZE), and on a success also takes a copy
// of its standard input, the pipe to the root helper (pidfd_getfd). It prints
// `ready` once it looks, and at the end one line: `tried T attached A pipes P`,
// T the refused tries on processes called `session`.

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define NEWEST 48
#define MOST 256

static int newest_pid(void) {
  char text[128];
  FILE *file = fopen("/proc/loadavg", "re");
  if (file == NULL) return -1;
  char *line = fgets(text, sizeof text, file);
  fclose(file);
  char *last = line == NULL ? NULL : strrchr(line, ' ');
  return last == NULL ? -1 : atoi(last);
}

static int called(int pid, const char *name) {
  char path[64], comm[32] = "";
  snprintf(path, sizeof path, "/proc/%d/comm", pid);
  FILE *file = fopen(path, "re");
  if (file == NULL) return 0;
  char *line = fgets(comm, sizeof comm, file);
  fclose(file);
  if (line == NULL) return 0;
  comm[strcspn(comm, "\n")] = '\0';
  return strcmp(comm, name) == 0;
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  time_t until = time(NULL) + atoi(argv[1]);
  long tried = 0, pipes = 0;
  int attached = 0, done[MOST];
  puts("ready");
  fflush(stdout);
  while (time(NULL) < until) {
    int newest = newest_pid();
    for (int pid = newest; pid > 1 && pid > newest - NEWEST; pid--) {
      int window = called(pid, "session");
      if (!window && !called(pid, "nails")) continue;
      int seen = 0;
      for (int i = 0; i < attached; i++) seen |= done[i] == pid;
      if (seen) continue;
      if (ptrace(PTRACE_SEIZE, pid, 0, 0) != 0) {
        tried += window;
        continue;
      }
      int process = (int)syscall(SYS_pidfd_open, pid, 0);
      if (process >= 0 && syscall(SYS_pidfd_getfd, process, 0, 0) >= 0) pipes++;
      if (attached < MOST) done[attached++] = pid;
    }
  }
  printf("tried %ld attached %d pipes %ld\n", tried, attached, pipes);
  return 0;
}
