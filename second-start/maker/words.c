// A tool of the maker, no part of the program. The public lines need a first file whose fingerprint is
// made of ordinary words. Its 24 signs are 0 to 9 and a to f, and the last line turns 0 to 9 into l
// to u. So this looks for a comment at the end of the file that makes words of the list out of them.
//   cc -O3 -march=native -pthread words.c -o words
//   ./words FILE LIST THREADS SECONDS [MOST [LETTERS]]
// It prints every name of at most MOST words (5) with its comment. For a trial only the first LETTERS
// of the 24 have to be words, 12 take minutes. All 24 take a graphics card and another program. The
// first file is then FILE with that comment as its last line. Look at it before you publish it with
//   b2sum -l96 FILE|tr 0-9 l-u
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef uint64_t u64;
typedef u64 four __attribute__((vector_size(32))); // four tries at once
enum { SIGNS = 24 };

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
static int last, place;                   // "place" is where the comment lies in the last block
static int most = 5, letters_of_words = SIGNS;
static uint8_t begins[1 << 24];  // which first six signs can become words
static int next[70000][16], nodes = 1; // the list as a tree, one step for each letter
static uint8_t word_ends[70000];
static const char sign_of[] = "lmnopqrstuabcdef";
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

// How many words the first letters make, 0 for none. No letter comes twice where two words meet, and
// there is only one way to read it. With "text" it writes the words there. "open" asks if six letters
// can become words, whatever comes behind them.
static int words_in(const u64 *h, char *text, int open) {
  int s[SIGNS], ways[SIGNS + 1] = {1}, count[SIGNS + 1] = {0}, from[SIGNS + 1];
  int end = open ? 6 : letters_of_words;
  for (int i = 0; i < end; i++) s[i] = h[i / 16] >> (i % 16 ^ 1) * 4 & 15;
  for (int i = 0; i < end; i++) {
    if (!ways[i] || (i && s[i] == s[i - 1])) continue;
    for (int k = i, at = 0; (at = next[at][s[k]]);) {
      if (++k == end && open) return 1;
      if (word_ends[at]) ways[k] += ways[i], count[k] = count[i] + 1, from[k] = i;
      if (k == end) break;
    }
  }
  if (open || ways[end] != 1 || count[end] > most) return 0;
  for (int k = end; text && k; k = from[k]) {
    for (int i = from[k]; i < k; i++) text[i + count[k] - 1] = sign_of[s[i]];
    if (k < end) text[k + count[k] - 1] = '-';
  }
  return count[end];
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
  for (int i = 0; i < 16; i++) m[i] = (four){} + block[i];
  // 12 letters count, so no try comes twice. It begins so far on in every second that a later start
  // never does the tries of an earlier one again. The first 4 letters are those of the thread
  u64 mine = 0;
  for (u64 n = (u64)time(0) << 28; !stop; n += 4) {
    if (!(n & 0xfffffff)) m[place] = (four){} + (mine = letters(n >> 40 << 20 | (u64)(uintptr_t)who));
    m[place + 1] = (four){letters(n), letters(n + 1), letters(n + 2), letters(n + 3)};
    for (int i = 0; i < 8; i++) h[i] = (four){} + before[i];
    hash(h, m);
    for (int k = 0; k < 4; k++) {
      if (!begins[h[0][k] & 0xffffff]) continue;
      u64 both[2] = {h[0][k], h[1][k]};
      char name[SIGNS + 1] = "", words[2 * SIGNS] = "";
      if (!words_in(both, words, 0)) continue;
      for (int i = 0; i < SIGNS; i++) name[i] = sign_of[both[i / 16] >> (i % 16 ^ 1) * 4 & 15];
      u64 end[2] = {mine, letters(n + k)};
      printf("%s  %s%.16s  %s\n", name, comment, (char *)end, words);
      fflush(stdout);
    }
    if (!(n & 0xfffff)) __atomic_fetch_add(&tries, 1 << 20, __ATOMIC_RELAXED);
  }
  return 0;
}

int main(int argc, char **argv) {
  static char file[100000];
  FILE *f = argc > 4 ? fopen(argv[1], "r") : 0, *list = f ? fopen(argv[2], "r") : 0;
  if (!list) return fprintf(stderr, "words FILE LIST THREADS SECONDS [MOST [LETTERS]]\n"), 1;
  int n = fread(file, 1, 90000, f), threads = atoi(argv[3]), seconds = atoi(argv[4]);
  if (argc > 5) most = atoi(argv[5]);
  if (argc > 6) letters_of_words = atoi(argv[6]);
  for (char w[100]; fscanf(list, "%99s", w) == 1;) {
    if (strlen(w) < 4 || strspn(w, sign_of) < strlen(w)) continue;
    int at = 0;
    for (char *c = w; *c; c++) {
      int *to = &next[at][strchr(sign_of, *c) - sign_of];
      at = *to ? *to : (*to = nodes++);
    }
    word_ends[at] = 1;
  }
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
  for (u64 i = 0; i < 1 << 24; i++) begins[i] = words_in(&i, 0, 1);
  pthread_t t[256];
  for (long i = 0; i < threads; i++) pthread_create(t + i, 0, search, (void *)(i + 1));
  sleep(seconds), stop = 1;
  for (int i = 0; i < threads; i++) pthread_join(t[i], 0);
  fprintf(stderr, "%.1f thousand million tries, %.0f million a second\n", tries / 1e9,
          tries / 1e6 / seconds);
}
