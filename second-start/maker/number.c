// A tool of the maker, no part of the program. The public line needs a first file whose 20 signs are
// a number that begins with 1. This looks for a comment at its end that does it, and for a number
// that can be remembered as five years, like 1292 1395 2005 1054 1401.
//   cc -O3 -march=native -pthread number.c -o number
//   ./number FILE THREADS SECONDS        prints every number of five years and its comment
//   ./number FILE THREADS SECONDS any    any number that fits, that takes a moment only
// The first file is then FILE with that comment as its last line. Look at it with b2sum -l80 before
// you publish it.
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef uint64_t u64;
typedef u64 four __attribute__((vector_size(32))); // four tries at once
enum { SIGNS = 20 };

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

static u64 before[8], block[16], length; // all of the file but its last block, that block, its size
static int last, place, any;              // "place" is where the comment lies in the last block
static uint8_t begins[65536];            // which first four signs fit
static char comment[200] = "# ";         // what the new last line begins with
static volatile int stop;
static u64 tries;

// one step of BLAKE2b, as in RFC 7693, for four files that differ in one word of the last block
static void hash(four *h, const four *m) {
  four v[16];
  for (int i = 0; i < 8; i++) v[i] = h[i], v[i + 8] = (four){} + start[i];
  v[12] ^= length;
  if (last) v[14] = ~v[14];
#define TURN(x, n) ((x) >> n | (x) << (64 - n))
#define MIX(a, b, c, d, x, y) \
  a += b + x, d = TURN(d ^ a, 32), c += d, b = TURN(b ^ c, 24), a += b + y, \
  d = TURN(d ^ a, 16), c += d, b = TURN(b ^ c, 63)
#pragma GCC unroll 12
  for (int r = 0; r < 12; r++) {
    const uint8_t *s = order[r % 10];
    MIX(v[0], v[4], v[8], v[12], m[s[0]], m[s[1]]);
    MIX(v[1], v[5], v[9], v[13], m[s[2]], m[s[3]]);
    MIX(v[2], v[6], v[10], v[14], m[s[4]], m[s[5]]);
    MIX(v[3], v[7], v[11], v[15], m[s[6]], m[s[7]]);
    MIX(v[0], v[5], v[10], v[15], m[s[8]], m[s[9]]);
    MIX(v[1], v[6], v[11], v[12], m[s[10]], m[s[11]]);
    MIX(v[2], v[7], v[8], v[13], m[s[12]], m[s[13]]);
    MIX(v[3], v[4], v[9], v[14], m[s[14]], m[s[15]]);
  }
  for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

static int fits(const char *s, int signs) { // digits after a 1, and in fours they are years
  if (*s != '1' || strspn(s, "0123456789") < (size_t)signs) return 0;
  for (int i = 0; i < signs && !any; i += 4) {
    int year = (s[i] - '0') * 1000 + (s[i + 1] - '0') * 100 + (s[i + 2] - '0') * 10 + s[i + 3] - '0';
    if (year < 1000 || year > 2026) return 0;
  }
  return 1;
}

static u64 letters(u64 number) { // eight letters or digits for 40 bits
  char text[8];
  for (int i = 0; i < 8; i++, number >>= 5) {
    int n = number & 31;
    text[i] = n < 26 ? 'a' + n : '2' + n - 26;
  }
  u64 result;
  memcpy(&result, text, 8);
  return result;
}

static void *search(void *who) {
  four m[16], h[8];
  u64 mine = letters((u64)time(0) << 8 | (u64)(uintptr_t)who);
  for (int i = 0; i < 16; i++) m[i] = (four){} + block[i];
  m[place] = (four){} + mine;
  for (u64 n = 0; !stop; n += 4) {
    m[place + 1] = (four){letters(n), letters(n + 1), letters(n + 2), letters(n + 3)};
    for (int i = 0; i < 8; i++) h[i] = (four){} + before[i];
    hash(h, m);
    for (int k = 0; k < 4; k++) {
      if (!begins[(uint16_t)h[0][k]]) continue;
      char s[SIGNS + 1];
      for (int i = 0; i < SIGNS / 2; i++)
        sprintf(s + 2 * i, "%02x", (int)(h[i / 8][k] >> i % 8 * 8 & 255));
      if (!fits(s, SIGNS)) continue;
      printf("%s  %s%.8s%.8s\n", s, comment, (char *)&m[place][k], (char *)&m[place + 1][k]);
      fflush(stdout);
    }
    if (!(n & 0xfffff)) __atomic_fetch_add(&tries, 1 << 20, __ATOMIC_RELAXED);
  }
  return 0;
}

int main(int argc, char **argv) {
  static char file[100000];
  FILE *f = argc > 3 ? fopen(argv[1], "r") : 0;
  if (!f) return fprintf(stderr, "number FILE THREADS SECONDS [any]\n"), 1;
  int n = fread(file, 1, 90000, f), threads = atoi(argv[2]), seconds = atoi(argv[3]);
  any = argc > 4;
  // the comment gets dots until its last 16 letters lie well: together with the end of the line in
  // the last block, and at a multiple of 8
  while ((n + strlen(comment)) % 8 || (n + strlen(comment)) % 128 > 104) strcat(comment, ".");
  n += sprintf(file + n, "%s", comment);
  place = n % 128 / 8, file[n + 16] = '\n', length = n + 17;
  memcpy(before, start, sizeof start);
  before[0] ^= 0x01010000 ^ SIGNS / 2;
  int full = n / 128 * 128;
  u64 all = length;
  for (int done = 0; done < full; done += 128) { // these blocks stay the same for every try
    four m[16], h[8];
    u64 one[16];
    memcpy(one, file + done, 128);
    for (int i = 0; i < 16; i++) m[i] = (four){} + one[i];
    for (int i = 0; i < 8; i++) h[i] = (four){} + before[i];
    last = 0, length = done + 128, hash(h, m);
    for (int i = 0; i < 8; i++) before[i] = h[i][0];
  }
  last = 1, length = all;
  memcpy(block, file + full, 128);
  for (int i = 0; i < 65536; i++) {
    char s[5];
    sprintf(s, "%02x%02x", i & 255, i >> 8);
    begins[i] = fits(s, 4);
  }
  pthread_t t[256];
  for (long i = 0; i < threads; i++) pthread_create(t + i, 0, search, (void *)(i + 1));
  sleep(seconds), stop = 1;
  for (int i = 0; i < threads; i++) pthread_join(t[i], 0);
  fprintf(stderr, "%.1f thousand million tries, %.0f million a second\n", tries / 1e9,
          tries / 1e6 / seconds);
}
