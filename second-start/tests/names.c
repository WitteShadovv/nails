// For card.py. Reads names and says what search.c thinks of them: does the card keep it, how many words
#define main the_tool
#include "../maker/search.c"
#undef main
int main(int argc, char **argv) {
  (void)argc;
  strcpy(list_name, argv[1]), letters = atoi(argv[2]), most = atoi(argv[3]);
  static char text[2000000];
  blake2b((u64[8]){0}, 32, text, 0); // so that it is used
  FILE *f = fopen(list_name, "rb");
  u64 h[8];
  int n = fread(text, 1, sizeof text, f);
  fclose(f), blake2b(h, 32, text, n);
  for (int i = 0; i < 32; i++) sprintf(listed + 2 * i, "%02x", ((uint8_t *)h)[i]);
  read_list();
  for (char name[100]; scanf("%99s", name) == 1;) {
    memset(h, 0, sizeof h);
    for (int i = 0; name[i]; i++)
      h[i / 16] |= (u64)(strchr(sign_of, name[i]) - sign_of) << (i % 16 ^ 1) * 4;
    printf("%d %d\n", stays(h[0]), words_in(h, 0, 0));
  }
}
