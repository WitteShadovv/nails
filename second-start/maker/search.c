// A tool of the makers, no part of the program. It looks for a last line of the first file that makes
// ordinary words out of its fingerprint, on a graphics card. The rules for good words are those of
// words.c. Everything it needs stands in job.txt, see check.py.
//   search [SECONDS [BUSY]]   without SECONDS until Ctrl C, BUSY is 1 to 100 of 100 parts of the time
// The last line is "# drand ROUND RANDOM ....", one letter a to p for the lane and 15 letters a to p
// for a number that counts up from 0. A lane ends with its first hit or at 2^bits, that is about the
// tries of one hit. So all lanes together have few hits, and nobody can hide many and choose.
// How far each lane came stands in ~/.local/state/word-search/progress, every hit in "hits" beside it,
// and the next start goes on there. A hit is also written here as a whole file with its name.
// Anybody with the same job.txt and files gets the same hits. To do only a part again, stop it and
// change the numbers in "progress", a lane with 2^bits is done.
#define CL_TARGET_OPENCL_VERSION 120
#include <CL/cl.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <windows.h>
#define fsync _commit
#define ftruncate _chsize
#define mkdir(name, mode) _mkdir(name)
#define rename(from, to) !MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING)
#define nap(ms) Sleep(ms)
#else
#include <fcntl.h>
#include <pthread.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#define nap(ms) usleep((ms) * 1000)
#endif

typedef uint64_t u64;
enum { LONGEST = 24, ROOM = 65535, SAME = 1 << 21 };

static const u64 start[8] = {0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b,
                             0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f,
                             0x1f83d9abfb41bd6b, 0x5be0cd19137e2179};
static const uint8_t order[10][16] = {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
                                      {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
                                      {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
                                      {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
                                      {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
                                      {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
                                      {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
                                      {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
                                      {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
                                      {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}};
static const char sign_of[] = "lmnopqrstuabcdef";

// what job.txt says
static char file_name[100], frozen[100], list_name[100], listed[100], random_hex[100];
static int signs, letters, most, lanes, each, bits;
static u64 round_number;

static char file[200000]; // the first file, and behind it the new last line
static int length;        // of all but the last sixteen signs and the end of the line
static u64 before[8];     // the fingerprint of these
static int next[70000][16], nodes = 1; // the list as a tree, one step for each letter
static uint8_t word_ends[70000];
static double pairs[100][16][16]; // how many words have this length, first and last sign
static uint32_t begins[1 << 19], goes_on[1 << 19], found[ROOM + 1];
static volatile sig_atomic_t stop;

static void end(const char *why) {
  fprintf(stderr, "\n%s\n", why);
  exit(1);
}
static void ctrl_c(int which) { (void)which, stop = 1; }
static double now(void) {
  struct timespec t;
  timespec_get(&t, TIME_UTC);
  return t.tv_sec + t.tv_nsec / 1e9;
}

// one block of BLAKE2b, RFC 7693
static void block(u64 *h, const u64 *m, u64 bytes, int last) {
  u64 v[16];
  for (int i = 0; i < 8; i++) v[i] = h[i], v[i + 8] = start[i];
  v[12] ^= bytes;
  if (last) v[14] = ~v[14];
#define TURN(x, n) ((x) >> n | (x) << (64 - n))
#define MIX(a, b, c, d, x, y) \
  a += b + x, d = TURN(d ^ a, 32), c += d, b = TURN(b ^ c, 24), a += b + y, \
  d = TURN(d ^ a, 16), c += d, b = TURN(b ^ c, 63)
  for (int r = 0; r < 12; r++) {
    const uint8_t *s = order[r % 10];
    for (int i = 0; i < 4; i++) MIX(v[i], v[i + 4], v[i + 8], v[i + 12], m[s[2 * i]], m[s[2 * i + 1]]);
    for (int i = 0; i < 4; i++)
      MIX(v[i], v[(i + 1) % 4 + 4], v[(i + 2) % 4 + 8], v[(i + 3) % 4 + 12], m[s[2 * i + 8]],
          m[s[2 * i + 9]]);
  }
  for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

static void blake2b(u64 *h, int size, const char *text, u64 many) {
  memcpy(h, start, 64), h[0] ^= 0x01010000 ^ size;
  for (u64 done = 0; done < many || !done; done += 128) {
    u64 m[16] = {0}, left = many - done;
    memcpy(m, text + done, left < 128 ? left : 128);
    block(h, m, left > 128 ? done + 128 : many, left <= 128);
  }
}

// reads a whole file and compares its fingerprint, "b2sum -l256", with the one in job.txt
static int slurp(const char *name, char *to, int room, const char *want) {
  FILE *f = fopen(name, "rb");
  int n = f ? (int)fread(to, 1, room, f) : -1;
  if (n < 0 || n == room) fprintf(stderr, "%s: ", name), end("This file is missing or too long.");
  fclose(f);
  u64 h[8];
  char is[65];
  blake2b(h, 32, to, n);
  for (int i = 0; i < 32; i++) sprintf(is + 2 * i, "%02x", ((uint8_t *)h)[i]);
  if (want && strcmp(is, want))
    fprintf(stderr, "%s: ", name), end("This is not the file that job.txt names.");
  return n;
}

// 32 bits as eight letters a to p, the highest first
static u64 eight(uint32_t n) {
  char text[8];
  for (int i = 0; i < 8; i++) text[i] = 'a' + (n >> (28 - 4 * i) & 15);
  u64 result;
  memcpy(&result, text, 8);
  return result;
}
static u64 high(int lane, u64 at) { return eight((uint32_t)lane << 28 | (uint32_t)(at >> 32)); }

static void fingerprint(u64 *h, int lane, u64 at) {
  u64 m[16] = {high(lane, at), eight((uint32_t)at), '\n'};
  memcpy(h, before, 64);
  block(h, m, length + 17, 1);
}

// As in words.c, but any first letter is good. How many words they make, 0 for none. No letter comes twice
// where two words meet, and there is only one way to read it. With "text" it writes the words there.
// "open" asks if six letters can become words, whatever comes behind them.
static int words_in(const u64 *h, char *text, int open) {
  int s[LONGEST] = {0}, ways[LONGEST + 1] = {1}, count[LONGEST + 1] = {0}, from[LONGEST + 1];
  int last = open ? 6 : letters;
  for (int i = 0; i < last; i++) s[i] = h[i / 16] >> (i % 16 ^ 1) * 4 & 15;
  for (int i = 0; i < last; i++) {
    if (!ways[i] || (i && s[i] == s[i - 1])) continue;
    for (int k = i, at = 0; (at = next[at][s[k]]);) {
      if (++k == last && open) return 1;
      if (word_ends[at]) ways[k] += ways[i], count[k] = count[i] + 1, from[k] = i;
      if (k == last) break;
    }
  }
  if (open || ways[last] != 1 || count[last] > most) return 0;
  for (int k = last; text && k; k = from[k]) {
    for (int i = from[k]; i < k; i++) text[i + count[k] - 1] = sign_of[s[i]];
    if (k < last) text[k + count[k] - 1] = '-';
  }
  return count[last];
}

// Marks in goes_on what letters 7 to 12 can be, wherever in a word they begin. "at" are the places in
// the tree that are possible, "joint" says that a word can end here, "was" is the letter before.
static void middle(int depth, uint32_t name, const int *at, int many, int joint, int was) {
  if (depth == 6) {
    goes_on[name >> 5] |= 1u << (name & 31);
    return;
  }
  int *to = malloc((many + 1) * sizeof *to);
  for (int s = 0; s < 16; s++) {
    int n = 0, ends = 0;
    for (int i = 0; i < many; i++)
      if (next[at[i]][s]) to[n++] = next[at[i]][s];
    if (joint && s != was && next[0][s]) to[n++] = next[0][s];
    for (int i = 0; i < n; i++) ends |= word_ends[to[i]];
    uint32_t with = name | (uint32_t)s << (depth ^ 1) * 4;
    if (depth + 6 >= letters) middle(depth + 1, with, at, many, joint, was); // may be anything
    else if (n) middle(depth + 1, with, to, n, ends, s);
  }
  free(to);
}
static int in(const uint32_t *table, uint32_t x) { return table[x >> 5] >> (x & 31) & 1; }
static int stays(u64 h) { return in(begins, h & 0xffffff) && in(goes_on, h >> 24 & 0xffffff); }

static void read_list(void) {
  static char text[2000000];
  text[slurp(list_name, text, sizeof text - 1, listed)] = 0;
  for (char *w = strtok(text, "\r\n"); w; w = strtok(0, "\r\n")) {
    int n = strlen(w), at = 0;
    if (n < 4 || n > 99 || (int)strspn(w, sign_of) < n) continue;
    if (nodes + n > 70000) end("The list is too long.");
    for (char *c = w; *c; c++) {
      int *to = &next[at][strchr(sign_of, *c) - sign_of];
      at = *to ? *to : (*to = nodes++);
    }
    if (!word_ends[at]++) pairs[n][strchr(sign_of, *w) - sign_of][strchr(sign_of, w[n - 1]) - sign_of]++;
  }
  for (uint32_t i = 0; i < 1 << 24; i++) {
    u64 h = i;
    if (words_in(&h, 0, 1)) begins[i >> 5] |= 1u << (i & 31);
  }
  int *all = malloc(nodes * sizeof *all);
  for (int i = 1; i < nodes; i++) all[i - 1] = i;
  middle(0, 0, all, nodes - 1, 1, -1);
  free(all);
}

// how many tries one hit needs on average, counted from the list
static double tries_for_a_hit(int letters, int most) {
  static double ways[LONGEST + 1][LONGEST + 1][16]; // so many letters, so many words, last letter
  double good = 0, all = 1;
  memset(ways, 0, sizeof ways);
  for (int n = 1; n <= letters; n++)
    for (int a = 0; a < 16; a++)
      for (int z = 0; z < 16; z++) {
        ways[n][1][z] += pairs[n][a][z];
        for (int k = 1; k < most; k++)
          for (int m = 1; m < n; m++)
            for (int was = 0; was < 16; was++)
              if (was != a) ways[n][k + 1][z] += ways[n - m][k][was] * pairs[m][a][z];
      }
  for (int k = 1; k <= most; k++)
    for (int z = 0; z < 16; z++) good += ways[letters][k][z];
  for (int i = 0; i < letters; i++) all *= 16;
  return good ? all / good : 1e99;
}

static const char *human(double s) {
  static char text[4][40];
  static int which;
  char *t = text[which++ % 4];
  if (s < 100) sprintf(t, "%.0f seconds", s);
  else if (s < 6000) sprintf(t, "%.0f minutes", s / 60);
  else if (s < 172800) sprintf(t, "%.1f hours", s / 3600);
  else if (s < 1e8) sprintf(t, "%.0f days", s / 86400);
  else sprintf(t, "%.0f years", s / 31557600);
  return t;
}

// ---- the card
static cl_command_queue queue;
static cl_kernel look;
static cl_mem on_card;

static void good(cl_int answer, const char *what) {
  if (answer == CL_SUCCESS) return;
  fprintf(stderr, "\nOpenCL: %s: error %d", what, answer);
  end("The card or its driver has a problem.");
}

static cl_device_id choose(void) {
  cl_platform_id platforms[16];
  cl_uint many = 0;
  cl_device_id best = 0;
  clGetPlatformIDs(16, platforms, &many);
  if (many > 16) many = 16;
  for (int type = 0; type < 2 && !best; type++) { // a real card, or else anything
    double most_power = 0;
    for (cl_uint p = 0; p < many; p++) {
      cl_device_id devices[16];
      cl_uint n = 0;
      if (clGetDeviceIDs(platforms[p], type ? CL_DEVICE_TYPE_ALL : CL_DEVICE_TYPE_GPU, 16, devices, &n))
        continue;
      for (cl_uint d = 0; d < n && d < 16; d++) {
        cl_uint units = 0, mhz = 0;
        clGetDeviceInfo(devices[d], CL_DEVICE_MAX_COMPUTE_UNITS, sizeof units, &units, 0);
        clGetDeviceInfo(devices[d], CL_DEVICE_MAX_CLOCK_FREQUENCY, sizeof mhz, &mhz, 0);
        double power = (units + 1.) * (mhz + 1.);
        if (power > most_power) most_power = power, best = devices[d];
      }
    }
    if (type && best) fprintf(stderr, "NO GRAPHICS CARD FOUND. The processor plays one, that is slow.\n");
  }
  if (!best) end("No OpenCL found. Install the OpenCL driver of the card.");
  char name[200] = "", driver[200] = "", board[200] = "";
  clGetDeviceInfo(best, CL_DEVICE_NAME, sizeof name, name, 0);
  clGetDeviceInfo(best, CL_DRIVER_VERSION, sizeof driver, driver, 0);
  clGetDeviceInfo(best, 0x4038 /* CL_DEVICE_BOARD_NAME_AMD */, sizeof board, board, 0);
  printf("Card: %s %s, driver %s\n", board, name, driver);
  return best;
}

static void prepare_card(void) {
  cl_device_id card = choose();
  cl_int e;
  cl_context context = clCreateContext(0, 1, &card, 0, 0, &e);
  good(e, "context");
  queue = clCreateCommandQueue(context, card, 0, &e), good(e, "queue");
  static char text[20000], known[1000];
  text[slurp("card.cl", text, sizeof text - 1, 0)] = 0;
  int n = sprintf(known, "#define ROOM %d\n#define LENGTH %dUL\n", ROOM, length + 17);
  for (int i = 0; i < 8; i++)
    n += sprintf(known + n, "#define START%d 0x%016llxUL\n", i, (unsigned long long)before[i]);
  const char *both[2] = {known, text};
  cl_program program = clCreateProgramWithSource(context, 2, both, 0, &e);
  good(e, "source");
  if ((e = clBuildProgram(program, 1, &card, "", 0, 0))) {
    static char log[20000];
    clGetProgramBuildInfo(program, card, CL_PROGRAM_BUILD_LOG, sizeof log - 1, log, 0);
    fprintf(stderr, "%s\n", log), good(e, "translate card.cl");
  }
  look = clCreateKernel(program, "look", &e), good(e, "kernel");
  cl_mem one = clCreateBuffer(context, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof begins, begins, &e);
  good(e, "memory");
  cl_mem two = clCreateBuffer(context, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, sizeof goes_on, goes_on, &e);
  good(e, "memory");
  on_card = clCreateBuffer(context, CL_MEM_READ_WRITE, sizeof found, 0, &e), good(e, "memory");
  good(clSetKernelArg(look, 2, sizeof one, &one) | clSetKernelArg(look, 3, sizeof two, &two) |
           clSetKernelArg(look, 4, sizeof on_card, &on_card), "settings");
}

static int by_size(const void *a, const void *b) {
  uint32_t x = *(uint32_t *)a, y = *(uint32_t *)b;
  return x < y ? -1 : x > y;
}

// Lets the card try "many" numbers from "at". Those that stay are in found[1] and behind it, the
// smallest first. Gives back how many, or -1 when there was no room for all.
static int64_t run(int lane, u64 at, size_t many) {
  cl_ulong m0 = high(lane, at);
  cl_uint from = (cl_uint)at, zero = 0;
  good(clSetKernelArg(look, 0, sizeof m0, &m0) | clSetKernelArg(look, 1, sizeof from, &from), "settings");
  good(clEnqueueWriteBuffer(queue, on_card, CL_FALSE, 0, 4, &zero, 0, 0, 0), "write");
  good(clEnqueueNDRangeKernel(queue, look, 1, 0, &many, 0, 0, 0, 0), "run");
  good(clEnqueueReadBuffer(queue, on_card, CL_TRUE, 0, 4, found, 0, 0, 0), "read");
  uint32_t n = found[0];
  if (n > ROOM) return -1;
  if (n) good(clEnqueueReadBuffer(queue, on_card, CL_TRUE, 4, 4 * n, found + 1, 0, 0, 0), "read");
  qsort(found + 1, n, 4, by_size);
  return n;
}

// The processor does two million tries again. When the card found more, less or others, a driver or
// a card that runs too fast calculates wrong and would lose hits. "many" is less in small trials.
static void compare(int lane, u64 at) {
  size_t many = SAME;
  if ((uint32_t)at + (u64)many > 1ull << 32) at -= many;
  int64_t n;
  while ((n = run(lane, at, many)) < 0) many /= 2;
  int64_t same = 0;
  for (u64 i = at; i < at + many; i++) {
    u64 h[8];
    fingerprint(h, lane, i);
    if (stays(h[0]) && (same >= n || found[++same] != (uint32_t)i)) end("THE CARD CALCULATES WRONG.");
  }
  if (same != n) end("THE CARD CALCULATES WRONG.");
}

// ---- what stays when it stops: how far each lane came, always the same size, and one line for each
// hit. Both begin with the line of the job. A thread of its own writes, so the card never waits for a
// disk. What can't be written stays in memory until it can.
static char folder[500], job[500], progress[600], progress_new[600], hits_file[600];
static u64 at[16], known[16]; // the next number of a lane, and up to where its hits stand in the file
static int hits[16];
static char *news;            // the lines of hits that are not in the file yet
static size_t newly, on_disk; // how long they are, and how long the file is
static struct {               // what the thread writes
  char lanes[1200], *hits;
  size_t many, of_news;
  int hits_bad, bad, state; // 1 is at work, 2 has ended
} pen;

static int done(int lane) { return at[lane] >> bits || hits[lane] >= each; }

// writes and closes, and gives back what went wrong
static int put(FILE *f, const char *text, size_t many) {
  int bad = !f || fwrite(text, 1, many, f) != many || fflush(f) || fsync(fileno(f));
  int why = errno;
  if (f && fclose(f) && !bad) bad = 1, why = errno;
  return bad ? why ? why : EIO : 0;
}

// First the hits, then how far it came. So a hit can be found again, but none is ever left out.
static void *write_down(void *nothing) {
  FILE *f = fopen(hits_file, "ab");
  // half a line of a disk that was full goes away first
  if (f && !fseek(f, 0, SEEK_END) && (size_t)ftell(f) > on_disk && ftruncate(fileno(f), on_disk)) fclose(f), f = 0;
  pen.bad = pen.hits_bad = put(f, pen.hits, pen.many);
  if (!pen.bad) {
    on_disk += pen.many;
    pen.bad = put(fopen(progress_new, "wb"), pen.lanes, strlen(pen.lanes));
    if (!pen.bad && rename(progress_new, progress)) pen.bad = errno;
  }
  __atomic_store_n(&pen.state, 2, __ATOMIC_RELEASE);
  return nothing;
}
static int writes(void) { return __atomic_load_n(&pen.state, __ATOMIC_ACQUIRE) == 1; }

static void has_written(void) {
  static int was_bad;
  if (writes() || !pen.state) return;
  if (!pen.hits_bad) memmove(news, news + pen.of_news, newly -= pen.of_news);
  if (pen.bad && !was_bad)
    printf("\n%s can't be written: %s.\nThe search goes on and tries it again every minute.\n", folder,
           strerror(pen.bad));
  if (!pen.bad && was_bad) printf("\n%s can be written again, nothing is missing.\n", folder);
  was_bad = pen.bad, pen.state = 0, free(pen.hits);
}

static void save(void) {
  has_written();
  char *to = pen.lanes + sprintf(pen.lanes, "%s", job);
  for (int i = 0; i < 16; i++)
    to += sprintf(to, "lane %c %19llu %10d\n", 'a' + i, (unsigned long long)at[i], hits[i]);
  pen.hits = malloc(newly + sizeof job);
  pen.many = on_disk ? 0 : sprintf(pen.hits, "%s", job);
  if (newly) memcpy(pen.hits + pen.many, news, newly);
  pen.many += newly, pen.of_news = newly, pen.state = 1;
#ifndef _WIN32
  pthread_t thread;
  if (!pthread_create(&thread, 0, write_down, 0)) pthread_detach(thread);
  else
#endif
    write_down(0);
}

// says no when the file belongs to another search, and what is different
static int belongs(FILE *f, const char *name) {
  static const char *part[] = {"for", "first file", "list of words", "number of signs", "number of letters",
                               "number of words", "number of lanes", "hits of each lane", "length of a lane",
                               "round of the random number", "random number"};
  char line[500] = "", mine[500];
  if (!fgets(line, sizeof line, f) || !strchr(line, '\n')) return 0; // empty, or a power cut in the first line
  if (!strcmp(line, job)) return 1;
  strcpy(mine, job);
  char *a = line, *b = mine;
  int i = 0;
  while (i < 10 && !strncmp(a, b, strcspn(b, " \n") + 1)) a += strcspn(b, " \n") + 1, b += strcspn(b, " \n") + 1, i++;
  fprintf(stderr, "\n%s belongs to another search, its %s is another one. Nothing was started and\n"
          "nothing was changed. If you need that search no more, type:  mv %s %s-old", name, part[i], folder, folder);
  end("");
  return 0;
}

static void go_on(void) { // finds the folder and reads what stands there
  const char *state = getenv("XDG_STATE_HOME"), *home = getenv("HOME");
#ifdef _WIN32
  state = getenv("LOCALAPPDATA");
#endif
  if (state && *state) snprintf(folder, 400, "%s/word-search", state);
  else snprintf(folder, 400, "%s/.local/state/word-search", home ? home : ".");
  for (char *c = folder + 1; (c = strchr(c, '/')); c++) *c = 0, mkdir(folder, 0700), *c = '/';
  mkdir(folder, 0700);
  sprintf(progress, "%s/progress", folder), sprintf(progress_new, "%s.new", progress);
  sprintf(hits_file, "%s/hits", folder);
#ifndef _WIN32
  if (flock(open(folder, O_RDONLY), LOCK_EX | LOCK_NB) && errno == EWOULDBLOCK)
    end("This search runs already in another window.");
#endif
  char line[600], letter;
  unsigned long long number;
  int count;
  FILE *f = fopen(progress, "rb");
  if (!f && errno != ENOENT && errno != ENOTDIR) fprintf(stderr, "\n%s: %s", progress, strerror(errno)), end("This file can't be read.");
  if (f && !belongs(f, progress)) end("The file \"progress\" is empty. That should never be, so look at the disk.");
  while (f && fgets(line, sizeof line, f))
    if (sscanf(line, "lane %c %llu %d", &letter, &number, &count) == 3 && letter >= 'a' && letter <= 'p')
      at[letter - 'a'] = number, hits[letter - 'a'] = count;
  if (f) fclose(f);
  if ((f = fopen(hits_file, "rb")) && belongs(f, hits_file)) {
    on_disk = strlen(job);
    while (fgets(line, sizeof line, f) && strchr(line, '\n')) {
      on_disk += strlen(line);
      if (sscanf(line, "hit %c %llu", &letter, &number) == 2 && letter >= 'a' && letter <= 'p')
        known[letter - 'a'] = number + 1;
    }
  }
  if (f) fclose(f);
  printf("How far it came and all hits stand in %s\n", folder);
}

int main(int argc, char **argv) {
  double seconds = argc > 1 ? atof(argv[1]) : 0, busy = argc > 2 ? atof(argv[2]) : 100;
  if (busy < 1 || busy > 100) busy = 100;
  setvbuf(stdout, 0, _IONBF, 0);
  signal(SIGINT, ctrl_c), signal(SIGTERM, ctrl_c);
#ifdef _WIN32
  SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED); // no sleep while this runs
  // else a click into the window marks text there, and the search stands still until a key is pressed
  SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), ENABLE_EXTENDED_FLAGS | ENABLE_PROCESSED_INPUT);
#else
  setenv("RUSTICL_ENABLE", "radeonsi", 0); // Mesa shows AMD cards only when asked
#endif
  FILE *said = fopen("job.txt", "r");
  if (!said) end("job.txt is missing. Start this in its own folder.");
  char key[100], value[100];
  while (fscanf(said, "%99s %99s", key, value) == 2) {
    if (!strcmp(key, "file")) strcpy(file_name, value);
    if (!strcmp(key, "frozen")) strcpy(frozen, value);
    if (!strcmp(key, "list")) strcpy(list_name, value);
    if (!strcmp(key, "listed")) strcpy(listed, value);
    if (!strcmp(key, "signs")) signs = atoi(value);
    if (!strcmp(key, "letters")) letters = atoi(value);
    if (!strcmp(key, "most")) most = atoi(value);
    if (!strcmp(key, "lanes")) lanes = atoi(value);
    if (!strcmp(key, "each")) each = atoi(value);
    if (!strcmp(key, "bits")) bits = atoi(value);
    if (!strcmp(key, "round")) round_number = strtoull(value, 0, 10);
    if (!strcmp(key, "random")) strcpy(random_hex, value);
  }
  fclose(said);
  if (signs < 20 || signs > LONGEST || signs % 2 || letters < 8 || letters > signs || most < 1 ||
      most > LONGEST || lanes < 1 || lanes > 16 || each < 1 || bits < 1 || bits > 60 || !round_number)
    end("job.txt is not complete.");
  if (strlen(random_hex) != 64) end("job.txt has no random number yet. python3 check.py random");
  read_list();
  length = slurp(file_name, file, 100000, frozen);
  if (!length || file[length - 1] != '\n') end("The first file does not end with a whole line.");
  length += sprintf(file + length, "# drand %llu %s ", (unsigned long long)round_number, random_hex);
  while (length % 128) file[length++] = '.'; // so that the sixteen signs begin a block
  memcpy(before, start, 64), before[0] ^= 0x01010000 ^ signs / 2;
  for (int done = 0; done < length; done += 128) {
    u64 m[16];
    memcpy(m, file + done, 128);
    block(before, m, done + 128, 0);
  }

  snprintf(job, sizeof job, "for %s %s %d %d %d %d %d %d %llu %s\n", frozen, listed, signs, letters, most,
           lanes, each, bits, (unsigned long long)round_number, random_hex);
  go_on();
  prepare_card();
  double average = tries_for_a_hit(letters, most), begun = now(), shown = begun, saved = begun, compared = 0;
  double tries = 0, worked = 0;
  size_t size = 1 << 16;
  int lane = 0;
  printf("%d letters, %d of them words, up to %d words. One hit needs %.3g tries on average, a lane has\n"
         "%.3g. Ctrl C stops, the next start goes on there.\n", signs, letters, most, average, (double)(1ull << bits));
  while (!stop && (!seconds || now() - begun < seconds)) {
    while (lane < lanes && done(lane)) lane++;
    if (lane == lanes) break;
    u64 here = at[lane];
    if (now() - compared > 600) compare(lane, here), compared = now();
    if (!tries) begun = now(); // the first comparison does not count
    size_t many = size;
    if ((uint32_t)here + (u64)many > 1ull << 32) many = (1ull << 32) - (uint32_t)here;
    if (many > (1ull << bits) - here) many = (1ull << bits) - here;
    double t = now();
    int64_t n = run(lane, here, many);
    t = now() - t;
    if (n < 0) {
      size /= 2;
      continue;
    }
    for (int64_t i = 1; i <= n && hits[lane] < each; i++) {
      u64 h[8], one = (here >> 32 << 32) + found[i];
      char words[2 * LONGEST] = "", name[LONGEST + 1] = "", last[17] = "";
      fingerprint(h, lane, one);
      if (!stays(h[0])) end("THE CARD CALCULATES WRONG.");
      if (!words_in(h, words, 0)) continue;
      for (int k = 0; k < signs; k++) name[k] = sign_of[h[k / 16] >> (k % 16 ^ 1) * 4 & 15];
      u64 text[2] = {high(lane, one), eight((uint32_t)one)};
      memcpy(last, text, 16);
      char *begin = file + length;
      while (begin[-1] != '\n') begin--;
      sprintf(file + length, "%s\n", last);
      if (++hits[lane] == each) many = one + 1 - here;
      if (one < known[lane]) continue; // from the last minute before a stop, it stands in the file
      news = realloc(news, newly + 600);
      newly += sprintf(news + newly, "hit %c %llu %s %s %s", 'a' + lane, (unsigned long long)one, name, words, begin);
      printf("\r%-78s\rHIT in lane %c: %s\n%s", "", 'a' + lane, words, begin);
      FILE *f = fopen(name, "wb");
      if (!f || fwrite(file, 1, length + 17, f) != (size_t)length + 17 || fclose(f))
        printf("(%s can't be written. The line above is all that is needed.)\n", name);
      saved = 0;
    }
    at[lane] = here + many, tries += many, worked += t;
    if (t < .02 && size < 1u << 30) size *= 2; // 20 to 40 thousandths of a second at a time, so
    if (t > .05 && size > 1 << 12) size /= 2;  // that the screen stays usable
    if (busy < 100) nap((unsigned)(t * 1000 * (100 / busy - 1)) + 1);
    double clock = now(), speed = tries / (clock - begun);
    if (clock - saved > 60 && !writes()) save(), saved = clock;
    has_written();
    if (clock - shown > 2) {
      shown = clock;
      printf("\rlane %c, %.4g tries in it, %.0f million a second, a hit every %s    ", 'a' + lane,
             (double)at[lane], speed / 1e6, human(average / speed));
    }
  }
  while (writes()) nap(5);
  save();
  while (writes()) nap(5);
  has_written();
  double speed = tries / (now() - begun);
  printf("\r%-78s\r", "");
  if (tries) {
    printf("SPEED: %.1f million tries a second. The card worked %.0f of 100 parts of the time.\n"
           "At this speed one hit needs on average, however long it has run:\n",
           speed / 1e6, 100 * worked / (now() - begun));
    static const int sizes[4][2] = {{22, 5}, {24, 4}, {24, 5}, {24, 6}};
    for (int i = 0; i < 4; i++) {
      double s = tries_for_a_hit(sizes[i][0], sizes[i][1]) / speed;
      printf("  %d letters, up to %d words: %s. 19 of 20 come within %s. In a week: %.2g\n", sizes[i][0],
             sizes[i][1], human(s), human(3 * s), 604800 / s);
    }
  }
  while (lane < lanes && done(lane)) lane++;
  if (lane == lanes) printf("All lanes are done.\n");
  if (newly) printf("NOT ON THE DISK, copy it from here:\n%.*s", (int)newly, news);
  printf("How far it came and all hits stand in %s\n", folder);
}
