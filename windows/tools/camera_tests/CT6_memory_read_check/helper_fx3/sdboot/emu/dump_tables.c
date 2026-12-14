#include <stdio.h>
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
#include "fx3_expected.h"
static void hex(const u8 *b, u32 n) { for (u32 i = 0; i < n; i++) printf("%02x", b[i]); }
int main(void) {
    printf("id_files\n");
    for (u64 i = 0; i < sizeof id_files / sizeof id_files[0]; i++) { printf(" %s ", id_files[i].name); hex(id_files[i].sha256, 32); printf("\n"); }
    printf("lm_sites\n");
    for (u64 i = 0; i < sizeof lm_sites / sizeof lm_sites[0]; i++) { printf(" %x %x ", lm_sites[i].offset, lm_sites[i].length); hex(lm_sites[i].stock, lm_sites[i].length); printf(" "); hex(lm_sites[i].target, lm_sites[i].length); printf("\n"); }
    printf("cp_sites\n");
    for (u64 i = 0; i < sizeof cp_sites / sizeof cp_sites[0]; i++) printf(" %s\n", cp_sites[i].name);
    return 0;
}
