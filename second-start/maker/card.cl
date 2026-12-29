// The part of search.c that runs on the graphics card. Before it stand START0 to START7 (the
// fingerprint of everything before the last block), LENGTH (of the whole file) and ROOM.
// The last block is sixteen signs, the end of the line and zeros. So nearly all of it is known when
// this is translated, and the driver leaves out what needs no calculation.

// The card has registers of 32 bits. Turned in halves this is two steps, with shifts of 64 bits it is
// three and slower ones
#define SWAP(x) as_ulong(as_uint2(x).yx)
ulong turn(ulong x, uint n) {
  uint2 h = as_uint2(x);
  return as_ulong((uint2)(h.y << (32 - n) | h.x >> n, h.x << (32 - n) | h.y >> n));
}
#define MIX(a, b, c, d, x, y) \
  a += b + x, d = SWAP(d ^ a), c += d, b = turn(b ^ c, 24), a += b + y, \
  d = turn(d ^ a, 16), c += d, b = turn(SWAP(b ^ c), 31);
#define ROUND(a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p) \
  MIX(v0, v4, v8, v12, M##a, M##b) MIX(v1, v5, v9, v13, M##c, M##d) \
  MIX(v2, v6, v10, v14, M##e, M##f) MIX(v3, v7, v11, v15, M##g, M##h) \
  MIX(v0, v5, v10, v15, M##i, M##j) MIX(v1, v6, v11, v12, M##k, M##l) \
  MIX(v2, v7, v8, v13, M##m, M##n) MIX(v3, v4, v9, v14, M##o, M##p)
#define M0 high
#define M1 low
#define M2 10UL
#define M3 0UL
#define M4 0UL
#define M5 0UL
#define M6 0UL
#define M7 0UL
#define M8 0UL
#define M9 0UL
#define M10 0UL
#define M11 0UL
#define M12 0UL
#define M13 0UL
#define M14 0UL
#define M15 0UL
#define IN(table, x) (table[(x) >> 5] >> ((x) & 31) & 1)

// "high" is the first eight of the sixteen signs. The last eight are the number of this try, as
// letters a to p. A try stays when its letters 1 to 6 can begin words and 7 to 12 can go on with
// them. The processor looks at the rest.
kernel void look(ulong high, uint from, global const uint *begins, global const uint *goes_on,
                 global uint *found) {
  uint number = from + (uint)get_global_id(0);
  ulong low = as_uint(as_uchar4(number).s3210);
  low = (low | low << 16) & 0x0000ffff0000ffffUL;
  low = (low | low << 8) & 0x00ff00ff00ff00ffUL;
  low = ((low >> 4 | low << 8) & 0x0f0f0f0f0f0f0f0fUL) + 0x6161616161616161UL;
  ulong v0 = START0, v1 = START1, v2 = START2, v3 = START3;
  ulong v4 = START4, v5 = START5, v6 = START6, v7 = START7;
  ulong v8 = 0x6a09e667f3bcc908UL, v9 = 0xbb67ae8584caa73bUL, v10 = 0x3c6ef372fe94f82bUL;
  ulong v11 = 0xa54ff53a5f1d36f1UL, v12 = 0x510e527fade682d1UL ^ LENGTH;
  ulong v13 = 0x9b05688c2b3e6c1fUL, v14 = ~0x1f83d9abfb41bd6bUL, v15 = 0x5be0cd19137e2179UL;
  ROUND(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
  ROUND(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3)
  ROUND(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4)
  ROUND(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8)
  ROUND(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13)
  ROUND(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9)
  ROUND(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11)
  ROUND(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10)
  ROUND(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5)
  ROUND(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0)
  ROUND(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
  ROUND(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3)
  ulong name = START0 ^ v0 ^ v8; // the first 16 letters
  uint one = name & 0xffffff, two = name >> 24 & 0xffffff;
  if (IN(begins, one) && IN(goes_on, two)) {
    uint place = atomic_inc(found);
    if (place < ROOM) found[place + 1] = number;
  }
}
