// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later
//
// load MEGABYTES MILLISECONDS SECONDS
//
// An ordinary command that uses as much as the window does: it holds
// MEGABYTES of memory, computes for MILLISECONDS of CPU time and ends after
// SECONDS. systemd logs what a login scope used once that is worth a line, so
// the controls need such a command to show whether the window's line differs.

#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc != 4) return 2;
  size_t size = (size_t)atol(argv[1]) << 20;
  unsigned char *held = malloc(size);
  if (held == NULL) return 1;
  memset(held, 0x5a, size);
  volatile unsigned long sum = 0;
  clock_t until = (clock_t)(atol(argv[2]) * (CLOCKS_PER_SEC / 1000));
  while (clock() < until)
    for (size_t i = 0; i < size; i += 4096) sum += held[i];
  sleep((unsigned)atoi(argv[3]));
  return sum > 0 && held[0] == 0x5a ? 0 : 1;
}
