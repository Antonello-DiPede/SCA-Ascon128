/*
 * test_vectors.c — Verify ASCON-128a implementation against official KAT
 *
 * Compile (from simpleserial-ascon/ directory):
 *   gcc -o test_vectors test_vectors.c aead.c -I. -DNDEBUG
 *
 * Run:
 *   ./test_vectors
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "crypto_aead.h"
#include "api.h"

/* Convert hex string to bytes. Returns number of bytes. */
static int hex2bytes(const char *hex, unsigned char *out) {
    int len = 0;
    while (*hex) {
        unsigned int byte;
        if (sscanf(hex, "%2x", &byte) != 1) break;
        out[len++] = (unsigned char)byte;
        hex += 2;
    }
    return len;
}

/* Print bytes as hex */
static void print_hex(const unsigned char *data, int len) {
    for (int i = 0; i < len; i++)
        printf("%02X", data[i]);
}

/* Run one test vector. Returns 0 on pass, 1 on fail. */
static int test_one(int count,
                    const char *key_hex, const char *nonce_hex,
                    const char *pt_hex,  const char *ad_hex,
                    const char *ct_hex)
{
    unsigned char key[16], nonce[16];
    unsigned char pt[256], ad[256], ct_expected[512];
    unsigned char ct_actual[512];
    unsigned long long clen_actual = 0;

    hex2bytes(key_hex, key);
    hex2bytes(nonce_hex, nonce);
    int pt_len = pt_hex[0] ? hex2bytes(pt_hex, pt) : 0;
    int ad_len = ad_hex[0] ? hex2bytes(ad_hex, ad) : 0;
    int ct_len = hex2bytes(ct_hex, ct_expected);

    crypto_aead_encrypt(ct_actual, &clen_actual,
                        pt, pt_len,
                        ad, ad_len,
                        NULL, nonce, key);

    if ((int)clen_actual != ct_len || memcmp(ct_actual, ct_expected, ct_len) != 0) {
        printf("FAIL  Count=%d\n", count);
        printf("  Expected CT: "); print_hex(ct_expected, ct_len); printf("\n");
        printf("  Got CT:      "); print_hex(ct_actual, (int)clen_actual); printf("\n");
        return 1;
    }
    return 0;
}

int main(void) {
    int pass = 0, fail = 0;

    printf("=== ASCON-128a Test Vector Verification ===\n\n");

    /* Count 1: no PT, no AD (tag only) */
    if (!test_one(1,
        "000102030405060708090A0B0C0D0E0F",
        "101112131415161718191A1B1C1D1E1F",
        "", "",
        "4F9C278211BEC9316BF68F46EE8B2EC6"))
    { pass++; printf("PASS  Count=1   (no PT, no AD)\n"); }
    else fail++;

    /* Count 2: no PT, 1 byte AD */
    if (!test_one(2,
        "000102030405060708090A0B0C0D0E0F",
        "101112131415161718191A1B1C1D1E1F",
        "", "30",
        "CCCB674FE18A09A285D6AB11B35675C0"))
    { pass++; printf("PASS  Count=2   (no PT, 1B AD)\n"); }
    else fail++;

    /* Count 17: no PT, 16 bytes AD (full block) */
    if (!test_one(17,
        "000102030405060708090A0B0C0D0E0F",
        "101112131415161718191A1B1C1D1E1F",
        "", "303132333435363738393A3B3C3D3E3F",
        "E4230CDB8330EE9DC0CFD7C7B346E6DC"))
    { pass++; printf("PASS  Count=17  (no PT, 16B AD)\n"); }
    else fail++;

    /* Count 34: 1 byte PT, no AD */
    if (!test_one(34,
        "000102030405060708090A0B0C0D0E0F",
        "101112131415161718191A1B1C1D1E1F",
        "20", "",
        "E8DD576ABA1CD3E6FC704DE02AEDB79588"))
    { pass++; printf("PASS  Count=34  (1B PT, no AD)\n"); }
    else fail++;

    /* Count 67: 2 bytes PT, no AD */
    if (!test_one(67,
        "000102030405060708090A0B0C0D0E0F",
        "101112131415161718191A1B1C1D1E1F",
        "2021", "",
        "E8C35A12D2A396E76224F6EE5418F6465197"))
    { pass++; printf("PASS  Count=67  (2B PT, no AD)\n"); }
    else fail++;

    /* Count 133: 4 bytes PT, no AD */
    if (!test_one(133,
        "000102030405060708090A0B0C0D0E0F",
        "101112131415161718191A1B1C1D1E1F",
        "20212223", "",
        "E8C3DEEE03C0A96A9B09B64CDE66D9AB0796CD04"))
    { pass++; printf("PASS  Count=133 (4B PT, no AD)\n"); }
    else fail++;

    /* Count 529: 16 bytes PT (full block), no AD */
    if (!test_one(529,
        "000102030405060708090A0B0C0D0E0F",
        "101112131415161718191A1B1C1D1E1F",
        "202122232425262728292A2B2C2D2E2F", "",
        "E8C3DEEE246CC5EAE3E872313897A2BB9EAA915C9DD3245D77048F24D46D27A7"))
    { pass++; printf("PASS  Count=529 (16B PT, no AD)\n"); }
    else fail++;

    /* Count 1057: 16 bytes PT, no AD (same as 529 for double check) */
    /* Actually Count 1057 is 32 bytes PT */
    if (!test_one(1057,
        "000102030405060708090A0B0C0D0E0F",
        "101112131415161718191A1B1C1D1E1F",
        "202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F", "",
        "E8C3DEEE246CC5EAE3E872313897A2BB6089AA3E15E80307970F2D1F006654C2AAA5FA172CB9F07D07463CEFC7440BC1"))
    { pass++; printf("PASS  Count=1057 (32B PT, no AD)\n"); }
    else fail++;

    /* Count 35: 1 byte PT, 1 byte AD */
    if (!test_one(35,
        "000102030405060708090A0B0C0D0E0F",
        "101112131415161718191A1B1C1D1E1F",
        "20", "30",
        "962B8016836C75A7D86866588CA245D886"))
    { pass++; printf("PASS  Count=35  (1B PT, 1B AD)\n"); }
    else fail++;

    /* Count 265: 8 bytes PT, no AD */
    if (!test_one(265,
        "000102030405060708090A0B0C0D0E0F",
        "101112131415161718191A1B1C1D1E1F",
        "2021222324252627", "",
        "E8C3DEEE246CC5EAE455EF6B33B782A3DD91ED6695373C27"))
    { pass++; printf("PASS  Count=265 (8B PT, no AD)\n"); }
    else fail++;

    printf("\n=== Results: %d passed, %d failed ===\n", pass, fail);
    return fail > 0 ? 1 : 0;
}
