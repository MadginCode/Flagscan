#include <stdio.h>
#include <string.h>
#include <stdint.h>

static const unsigned char expected[] = {0x15, 0x5f, 0x02, 0x15, 0x48, 0x0c, 0x1c, 0x41, 0x3c, 0x13, 0x5d, 0x10, 0x2c, 0x54, 0x0c, 0x0f};
static const char key[] = "s3cr3t";

void tea_encrypt(uint32_t v[2], const uint32_t k[4]) {
    uint32_t v0 = v[0], v1 = v[1], sum = 0;
    const uint32_t delta = 0x9E3779B9;
    for (int i = 0; i < 32; i++) {
        sum += delta;
        v0 += ((v1 << 4) + k[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k[1]);
        v1 += ((v0 << 4) + k[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k[3]);
    }
    v[0] = v0;
    v[1] = v1;
}

int check(const char *input) {
    size_t n = strlen(input);
    if (n != sizeof(expected)) return 0;
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)(input[i] ^ key[i % 6]) != expected[i]) return 0;
    }
    return 1;
}

int main(void) {
    char buf[128];
    if (!fgets(buf, sizeof(buf), stdin)) return 1;
    buf[strcspn(buf, "\n")] = 0;
    if (check(buf)) {
        uint32_t block[2] = {0x12345678, 0x9abcdef0};
        const uint32_t k[4] = {1, 2, 3, 4};
        tea_encrypt(block, k);
        printf("Correct! %08x%08x\n", block[0], block[1]);
    } else {
        printf("Wrong\n");
    }
    return 0;
}
