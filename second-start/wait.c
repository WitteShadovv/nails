// Waits in memory for the last moment of an ordinary power-off. Then it puts our program where
// systemd looks for one.   wait SECONDS DISK...   The disks are those that must stay unlocked.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LAST "/proc/1/root/run/initramfs/" // here systemd looks

static void copy(const char *from, const char *to) {
  char part[65536], half[] = LAST "half";
  int in = open(from, O_RDONLY), out = open(half, O_WRONLY | O_CREAT | O_TRUNC, 0755);
  for (ssize_t n; (n = read(in, part, sizeof part)) > 0;)
    if (write(out, part, n) != n) return;
  close(in), close(out);
  rename(half, to); // in one step, so a half file is never started
}

static int read_text(const char *file, char *text, int size) {
  int f = open(file, O_RDONLY), n = f < 0 ? 0 : read(f, text, size - 1);
  if (f >= 0) close(f);
  return n;
}

int main(int argc, char **argv) {
  struct timespec moment = {0, 50000000}, now;
  clock_gettime(CLOCK_BOOTTIME, &now);
  time_t end = now.tv_sec + atoi(argv[1]);
  // nothing from the terminal that started us stays open, it would hold the normal system
  for (int i = 0; i < 1024; i++) close(i);
  for (int i = 0; i < 3; i++) open("/dev/null", O_RDWR);
  for (int i = 2; i < argc; i++) open(argv[i], O_RDONLY);
  argv[0][0] = '@'; // systemd leaves a program of root with this sign alive until the end
  for (char name[32] = ""; strncmp(name, "systemd-shutdow", 15); nanosleep(&moment, 0)) {
    read_text("/proc/1/comm", name, sizeof name);
    clock_gettime(CLOCK_BOOTTIME, &now);
    if (now.tv_sec > end) return 0; // nobody switched off, so nothing of us stays
  }
  // only "Power off" brings the second start, "Restart" stays a restart
  char line[4096] = "";
  for (int i = 0; i < 100 && read_text("/proc/1/cmdline", line, sizeof line) < 2; i++)
    nanosleep(&moment, 0);
  if (strcmp(line + strlen(line) + 1, "poweroff")) return 0;
  mkdir(LAST, 0700);
  copy("/busybox", LAST "busybox");
  copy("/shutdown", LAST "shutdown");
  for (;;) pause(); // keeps the disks and the tools until our program ends this one
}
