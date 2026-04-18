#include <stdio.h>
#include <string.h>
#include "mask.h"
#include "masked_aead.h"
#include "crypto_aead.h"
#include "word.h"
#include "minunit/minunit.h"

/*
 * Correctness tests for the masked ASCON-128A implementation.
 *
 * Strategy: for every test case we run both crypto_aead_encrypt /
 * crypto_aead_decrypt (reference, unmasked) and their masked counterparts
 * with the same key, nonce, plaintext and associated data.  The outputs
 * must be bitwise identical.
 *
 * The key is generated as two random uint64_t words (K0_raw, K1_raw),
 * stored into a byte array for the reference call, and masked with mask()
 * for the masked call.  This mirrors the real I/O contract: the caller
 * holds the unmasked key, masks it, and passes the shares to the masked
 * implementation.
 *
 * Test cases cover:
 *   - Empty plaintext, empty AD
 *   - Empty plaintext, non-empty AD
 *   - Plaintext < 8 bytes (partial first word, x[0] only)
 *   - Plaintext = 7 bytes (edge case for the < 8 branch)
 *   - Plaintext = 8 bytes (exactly one full word)
 *   - Plaintext between 8 and 16 bytes (full x[0], partial x[1])
 *   - Plaintext = 16 bytes (exactly one full rate block)
 *   - Plaintext > 16 bytes, not a multiple (partial last block)
 *   - Plaintext = 32 bytes (two full rate blocks)
 *   - Plaintext + non-empty AD (combined)
 *   - Invalid tag rejection (decrypt must return -1)
 *
 * Each test is repeated N_TESTS times with fresh random data.
 */

#define MAX_MSG_LEN 64
#define MAX_AD_LEN  40

/* ------------------------------------------------------------------ */
/* Global test data (filled by helpers before each test)              */
/* ------------------------------------------------------------------ */

static uint8_t        key[16];          /* raw key bytes for reference */
static uint8_t        npub[16];         /* random nonce                */
static uint8_t        msg[MAX_MSG_LEN]; /* plaintext buffer            */
static uint8_t        ad[MAX_AD_LEN];   /* associated data buffer      */
static masked_uint64_t K0_m, K1_m;     /* masked key halves           */

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

/*
 * Fill buf[0..len-1] with pseudo-random bytes from the shared PRNG.
 * Uses next() which returns uint64_t; bytes are written little-endian
 * (matching LOADBYTES / STOREBYTES conventions in word.h).
 */
static void fill_random_bytes(uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i + 8 <= len) {
        uint64_t r = next();
        STOREBYTES(buf + i, r, 8);
        i += 8;
    }
    if (i < len) {
        uint64_t r = next();
        STOREBYTES(buf + i, r, (int)(len - i));
    }
}

/*
 * Generate a fresh random key and nonce, then mask the key.
 * After this call:
 *   key[0..15]  = raw key bytes (for reference implementation)
 *   npub[0..15] = random nonce
 *   K0_m        = masked LOADBYTES(key, 8)
 *   K1_m        = masked LOADBYTES(key + 8, 8)
 */
static void setup_key_and_nonce(void) {
    fill_random_bytes(key,  16);
    fill_random_bytes(npub, 16);
    uint64_t K0_raw = LOADBYTES(key,     8);
    uint64_t K1_raw = LOADBYTES(key + 8, 8);
    mask(K0_m, K0_raw);
    mask(K1_m, K1_raw);
}

/* ------------------------------------------------------------------ */
/* minunit boilerplate                                                 */
/* ------------------------------------------------------------------ */

void test_setup(void)    {}
void test_teardown(void) {}

/* ------------------------------------------------------------------ */
/* Encrypt helper                                                      */
/* ------------------------------------------------------------------ */

/*
 * Encrypt m[0..mlen-1] with a[0..alen-1] as AD using both the reference
 * and the masked implementation.  Assert that outputs are identical.
 */
static void run_encrypt_test(const uint8_t *m, unsigned long long mlen,
                              const uint8_t *a, unsigned long long alen) {
    uint8_t           c_ref   [MAX_MSG_LEN + 16];
    uint8_t           c_masked[MAX_MSG_LEN + 16];
    unsigned long long clen_ref, clen_masked;

    setup_key_and_nonce();

    crypto_aead_encrypt(c_ref, &clen_ref,
                        m, mlen, a, alen, NULL, npub, key);

    masked_crypto_aead_encrypt(c_masked, &clen_masked,
                               m, mlen, a, alen, NULL, npub, K0_m, K1_m);

    mu_check(clen_ref == clen_masked);
    mu_check(memcmp(c_ref, c_masked, (size_t)clen_ref) == 0);
}

/* ------------------------------------------------------------------ */
/* Encrypt tests                                                        */
/* ------------------------------------------------------------------ */

MU_TEST(test_encrypt_empty_msg_empty_ad) {
    run_encrypt_test(msg, 0, ad, 0);
}

MU_TEST(test_encrypt_empty_msg_with_ad) {
    fill_random_bytes(ad, 13);
    run_encrypt_test(msg, 0, ad, 13);
}

MU_TEST(test_encrypt_msg_4_bytes) {
    fill_random_bytes(msg, 4);
    run_encrypt_test(msg, 4, ad, 0);
}

MU_TEST(test_encrypt_msg_7_bytes) {
    /* edge case: last byte before the 8-byte boundary */
    fill_random_bytes(msg, 7);
    run_encrypt_test(msg, 7, ad, 0);
}

MU_TEST(test_encrypt_msg_8_bytes) {
    /* exactly one full state word */
    fill_random_bytes(msg, 8);
    run_encrypt_test(msg, 8, ad, 0);
}

MU_TEST(test_encrypt_msg_12_bytes) {
    /* full x[0], partial x[1] */
    fill_random_bytes(msg, 12);
    run_encrypt_test(msg, 12, ad, 0);
}

MU_TEST(test_encrypt_msg_16_bytes) {
    /* exactly one full rate block */
    fill_random_bytes(msg, 16);
    run_encrypt_test(msg, 16, ad, 0);
}

MU_TEST(test_encrypt_msg_25_bytes) {
    /* one full block + partial second block */
    fill_random_bytes(msg, 25);
    run_encrypt_test(msg, 25, ad, 0);
}

MU_TEST(test_encrypt_msg_32_bytes) {
    /* exactly two full rate blocks */
    fill_random_bytes(msg, 32);
    run_encrypt_test(msg, 32, ad, 0);
}

MU_TEST(test_encrypt_msg_with_ad) {
    /* plaintext + non-empty associated data */
    fill_random_bytes(msg, 23);
    fill_random_bytes(ad,  17);
    run_encrypt_test(msg, 23, ad, 17);
}

MU_TEST(test_encrypt_msg_ad_multi_block) {
    /* multi-block AD */
    fill_random_bytes(msg, 32);
    fill_random_bytes(ad,  MAX_AD_LEN);
    run_encrypt_test(msg, 32, ad, MAX_AD_LEN);
}

/* ------------------------------------------------------------------ */
/* Decrypt helper                                                       */
/* ------------------------------------------------------------------ */

/*
 * Encrypt m[0..mlen-1] with the reference implementation to obtain a
 * valid ciphertext, then decrypt with both reference and masked.
 * Assert that both return 0 and produce the same plaintext.
 */
static void run_decrypt_test(const uint8_t *m, unsigned long long mlen,
                              const uint8_t *a, unsigned long long alen) {
    uint8_t           ciphertext[MAX_MSG_LEN + 16];
    unsigned long long clen;

    setup_key_and_nonce();
    crypto_aead_encrypt(ciphertext, &clen, m, mlen, a, alen, NULL, npub, key);

    /* reference decrypt */
    uint8_t           m_ref[MAX_MSG_LEN];
    unsigned long long mlen_ref;
    int ret_ref = crypto_aead_decrypt(m_ref, &mlen_ref, NULL,
                                      ciphertext, clen,
                                      a, alen, npub, key);

    /* masked decrypt */
    uint8_t           m_masked[MAX_MSG_LEN];
    unsigned long long mlen_masked;
    int ret_masked = masked_crypto_aead_decrypt(m_masked, &mlen_masked, NULL,
                                                ciphertext, clen,
                                                a, alen, npub, K0_m, K1_m);

    mu_check(ret_ref    == 0);
    mu_check(ret_masked == 0);
    mu_check(mlen_ref   == mlen_masked);
    if (mlen > 0)
        mu_check(memcmp(m_ref, m_masked, (size_t)mlen_ref) == 0);
}

/* ------------------------------------------------------------------ */
/* Decrypt tests                                                        */
/* ------------------------------------------------------------------ */

MU_TEST(test_decrypt_empty_msg_empty_ad) {
    run_decrypt_test(msg, 0, ad, 0);
}

MU_TEST(test_decrypt_empty_msg_with_ad) {
    fill_random_bytes(ad, 13);
    run_decrypt_test(msg, 0, ad, 13);
}

MU_TEST(test_decrypt_msg_4_bytes) {
    fill_random_bytes(msg, 4);
    run_decrypt_test(msg, 4, ad, 0);
}

MU_TEST(test_decrypt_msg_7_bytes) {
    fill_random_bytes(msg, 7);
    run_decrypt_test(msg, 7, ad, 0);
}

MU_TEST(test_decrypt_msg_8_bytes) {
    fill_random_bytes(msg, 8);
    run_decrypt_test(msg, 8, ad, 0);
}

MU_TEST(test_decrypt_msg_12_bytes) {
    fill_random_bytes(msg, 12);
    run_decrypt_test(msg, 12, ad, 0);
}

MU_TEST(test_decrypt_msg_16_bytes) {
    fill_random_bytes(msg, 16);
    run_decrypt_test(msg, 16, ad, 0);
}

MU_TEST(test_decrypt_msg_25_bytes) {
    fill_random_bytes(msg, 25);
    run_decrypt_test(msg, 25, ad, 0);
}

MU_TEST(test_decrypt_msg_32_bytes) {
    fill_random_bytes(msg, 32);
    run_decrypt_test(msg, 32, ad, 0);
}

MU_TEST(test_decrypt_msg_with_ad) {
    fill_random_bytes(msg, 23);
    fill_random_bytes(ad,  17);
    run_decrypt_test(msg, 23, ad, 17);
}

MU_TEST(test_decrypt_msg_ad_multi_block) {
    fill_random_bytes(msg, 32);
    fill_random_bytes(ad,  MAX_AD_LEN);
    run_decrypt_test(msg, 32, ad, MAX_AD_LEN);
}

/*
 * Tag rejection test: encrypt a message, corrupt one byte of the tag,
 * then verify that masked_crypto_aead_decrypt returns -1.
 */
MU_TEST(test_decrypt_invalid_tag) {
    fill_random_bytes(msg, 16);
    uint8_t           ciphertext[16 + 16];
    unsigned long long clen;
    setup_key_and_nonce();
    crypto_aead_encrypt(ciphertext, &clen, msg, 16, ad, 0, NULL, npub, key);

    /* flip one bit in the last byte of the tag */
    ciphertext[clen - 1] ^= 0x01;

    uint8_t           m_out[16];
    unsigned long long mlen_out;
    int ret = masked_crypto_aead_decrypt(m_out, &mlen_out, NULL,
                                         ciphertext, clen,
                                         ad, 0, npub, K0_m, K1_m);
    mu_check(ret == -1);
}

/* ------------------------------------------------------------------ */
/* Test suites                                                          */
/* ------------------------------------------------------------------ */

MU_TEST_SUITE(suite_masked_encrypt) {
    printf("\nINFO: masked encrypt — empty msg, empty AD:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_empty_msg_empty_ad);
    printf("\nINFO: masked encrypt — empty msg, with AD:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_empty_msg_with_ad);
    printf("\nINFO: masked encrypt — msg = 4 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_msg_4_bytes);
    printf("\nINFO: masked encrypt — msg = 7 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_msg_7_bytes);
    printf("\nINFO: masked encrypt — msg = 8 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_msg_8_bytes);
    printf("\nINFO: masked encrypt — msg = 12 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_msg_12_bytes);
    printf("\nINFO: masked encrypt — msg = 16 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_msg_16_bytes);
    printf("\nINFO: masked encrypt — msg = 25 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_msg_25_bytes);
    printf("\nINFO: masked encrypt — msg = 32 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_msg_32_bytes);
    printf("\nINFO: masked encrypt — msg + AD:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_msg_with_ad);
    printf("\nINFO: masked encrypt — multi-block AD:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_encrypt_msg_ad_multi_block);
}

MU_TEST_SUITE(suite_masked_decrypt) {
    printf("\nINFO: masked decrypt — empty msg, empty AD:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_empty_msg_empty_ad);
    printf("\nINFO: masked decrypt — empty msg, with AD:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_empty_msg_with_ad);
    printf("\nINFO: masked decrypt — msg = 4 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_msg_4_bytes);
    printf("\nINFO: masked decrypt — msg = 7 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_msg_7_bytes);
    printf("\nINFO: masked decrypt — msg = 8 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_msg_8_bytes);
    printf("\nINFO: masked decrypt — msg = 12 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_msg_12_bytes);
    printf("\nINFO: masked decrypt — msg = 16 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_msg_16_bytes);
    printf("\nINFO: masked decrypt — msg = 25 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_msg_25_bytes);
    printf("\nINFO: masked decrypt — msg = 32 bytes:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_msg_32_bytes);
    printf("\nINFO: masked decrypt — msg + AD:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_msg_with_ad);
    printf("\nINFO: masked decrypt — multi-block AD:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_msg_ad_multi_block);
    printf("\nINFO: masked decrypt — invalid tag rejection:\n");
    for (int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_decrypt_invalid_tag);
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */

int main(int argc, char *argv[]) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s S0 S1 S2 S3\n", argv[0]);
        fprintf(stderr, "  S0 S1 S2 S3: hex 64-bit xoshiro256** seeds\n");
        exit(1);
    }
    printf("\nTEST PARAMETERS:\n");
    printf("  - N_SHARES: %d\n", N_SHARES);
    printf("  - N_TESTS:  %d\n", N_TESTS);
    printf("  - SEEDS:    %s %s %s %s\n\n", argv[1], argv[2], argv[3], argv[4]);

    uint64_t state[4];
    for (int i = 0; i < 4; i++) sscanf(argv[i + 1], "%" SCNx64, &state[i]);
    seed(state);

    MU_SUITE_CONFIGURE(test_setup, test_teardown);
    MU_RUN_SUITE(suite_masked_encrypt);
    MU_RUN_SUITE(suite_masked_decrypt);
    MU_REPORT();
    return MU_EXIT_CODE;
}
