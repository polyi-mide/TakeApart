#include <stdio.h>
#include <string.h>

static const unsigned char KEY[9] = { 0x54, 0x41, 0x4B, 0x45, 0x41, 0x50, 0x41, 0x52, 0x54 };

int verify(const char *input) {
    size_t n = strlen(input);
    if (n != 9) return 0;
    for (int i = 0; i < 9; i++) {
        if ((unsigned char)(input[i] ^ 0x20) != KEY[i]) return 0;
    }
    return 1;
}

int main(void) {
    char buf[64];
    printf("license key: ");
    if (!fgets(buf, sizeof(buf), stdin)) return 1;
    buf[strcspn(buf, "\r\n")] = 0;
    if (verify(buf)) {
        printf("OK: license accepted\n");
        return 0;
    }
    printf("BAD key\n");
    return 1;
}
