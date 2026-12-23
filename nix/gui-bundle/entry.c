// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

// The window's entry in the bundle: <root>/gui/bin/session.
//
// The window is a glibc program, and the bundle carries its own glibc loader,
// so that no library of the computer it runs on is ever loaded. A program's
// loader is named by an absolute path in its ELF header (PT_INTERP), and the
// bundle's place is known only at run time. The window's program
// (<root>/gui/libexec/session) therefore names the loader as
// /proc/self/fd/3, and this static entry opens the bundle's loader
// (<root>/gui/lib/ld-linux-x86-64.so.2) as descriptor 3 before it runs the
// program with its own arguments and environment, unchanged.
//
// The kernel opens a program's loader before it closes the descriptors marked
// close-on-exec, so descriptor 3 is marked so: the loader is found through
// it, and the window starts with no descriptor of it. Run so, the process
// list shows the window as `session` with the command line it was given
// (comm and /proc/<pid>/exe are the program's, not the loader's), which
// running the loader as a command (`ld.so --argv0`) would not: that leaves
// the loader's whole command line, with the bundle's path, in
// /proc/<pid>/cmdline and names the process after the loader.
//
// Static (musl), so that it needs no loader of its own. It prints one line
// and exits 127 when it cannot run the window.

#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

// The descriptor the window's program names as its loader,
// /proc/self/fd/<LOADER_FD> (nix/gui-bundle/default.nix sets it).
#ifndef LOADER_FD
#error "LOADER_FD must be defined"
#endif

extern char **environ;

static int fail(const char *what) {
  // The launcher points standard error at /dev/null; a desktop or a
  // terminal that runs the entry by hand shows this line.
  dprintf(2, "session: %s\n", what);
  return 127;
}

int main(int argc, char **argv) {
  (void)argc;
  char gui[PATH_MAX];
  ssize_t length = readlink("/proc/self/exe", gui, sizeof gui - 1);
  if (length <= 0 || (size_t)length >= sizeof gui - 1) {
    return fail("cannot read /proc/self/exe");
  }
  gui[length] = '\0';
  // <gui>/bin/session: drop the file name and then bin.
  for (int i = 0; i < 2; i++) {
    char *slash = strrchr(gui, '/');
    if (slash == NULL || slash == gui) {
      return fail("is not inside a bundle");
    }
    *slash = '\0';
  }
  char loader[PATH_MAX];
  char program[PATH_MAX];
  int n = snprintf(loader, sizeof loader, "%s/lib/ld-linux-x86-64.so.2", gui);
  int m = snprintf(program, sizeof program, "%s/libexec/session", gui);
  if (n < 0 || (size_t)n >= sizeof loader || m < 0 || (size_t)m >= sizeof program) {
    return fail("the bundle's path is too long");
  }
  int fd = open(loader, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return fail("cannot open the bundle's loader");
  }
  if (fd != LOADER_FD) {
    if (dup3(fd, LOADER_FD, O_CLOEXEC) < 0) {
      return fail("cannot place the bundle's loader");
    }
    close(fd);
  }
  execve(program, argv, environ);
  return fail("cannot run the window's program");
}
