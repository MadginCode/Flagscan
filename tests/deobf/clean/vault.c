#include <stdio.h>
#include <string.h>
#include <stdint.h>

struct state {
    unsigned char s[256];
    int x, y;
};

static uint32_t crc32(const unsigned char *data, size_t len) {
    uint32_t crc = 0xFFFFFFFF;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            if (crc & 1)
                crc = (crc >> 1) ^ 0xEDB88320;
            else
                crc >>= 1;
        }
    }
    return ~crc;
}

static void rc4_init(struct state *st, const unsigned char *key, int keylen) {
    for (int i = 0; i < 256; i++)
        st->s[i] = (unsigned char)i;
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + st->s[i] + key[i % keylen]) % 256;
        unsigned char t = st->s[i];
        st->s[i] = st->s[j];
        st->s[j] = t;
    }
    st->x = 0;
    st->y = 0;
}

static unsigned char rc4_byte(struct state *st) {
    st->x = (st->x + 1) % 256;
    st->y = (st->y + st->s[st->x]) % 256;
    unsigned char t = st->s[st->x];
    st->s[st->x] = st->s[st->y];
    st->s[st->y] = t;
    return st->s[(st->s[st->x] + st->s[st->y]) % 256];
}

static int fib(int n) {
    return n < 2 ? n : fib(n - 1) + fib(n - 2);
}

static int score(const char *s) {
    int total = 0;
    for (; *s; s++) {
        switch (*s) {
        case 'a': case 'e': case 'i': case 'o': case 'u':
            total += 3;
            break;
        case '{':
        case '}':
            total += 7;
            break;
        default:
            total += 1;
        }
    }
    return total;
}

int main(void) {
    char line[128];
    int tries = 0;
again:
    if (!fgets(line, sizeof line, stdin))
        return 0;
    line[strcspn(line, "\n")] = '\0';
    tries++;
    if (strlen(line) == 0 && tries < 3)
        goto again;
    uint32_t c = crc32((const unsigned char *)line, strlen(line));
    struct state st;
    rc4_init(&st, (const unsigned char *)"vault", 5);
    unsigned char ks[8];
    for (int i = 0; i < 8; i++)
        ks[i] = rc4_byte(&st) ^ (unsigned char)(c >> (i % 4 * 8));
    printf("crc=%08x score=%d fib=%d tries=%d\n", c, score(line), fib(15), tries);
    printf("ks=");
    for (int i = 0; i < 8; i++)
        printf("%02x", ks[i]);
    printf("\t'%c'\n", line[0] ? line[0] : '?');
    if (c == 0x5A8B3D1Eu)
        puts("vault open");
    else
        puts("vault closed");
    return 0;
}
