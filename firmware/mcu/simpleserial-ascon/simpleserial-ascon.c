#include "hal.h"
#include "simpleserial.h"
#include "crypto_aead.h"
#include "masked_aead.h"
#include "mask.h"
#include "word.h"
#include "prng_init.h"
#include <stdint.h>
#include <string.h>
#include "masked_ascon.h"
#include "masked_permutations.h"
#include "constants.h"
#include "ascon.h"
#include "permutations.h"
#include "constants.h"

#define COREDEBUG_DEMCR (*((volatile uint32_t *)0xE000EDFC))
#define DWT_CTRL        (*((volatile uint32_t *)0xE0001000))
#define DWT_CYCCNT      (*((volatile uint32_t *)0xE0001004))

/*
 * SimpleSerial commands:
 *   'k' (16 bytes) — set the 128-bit AES/ASCON key
 *   'p' (16 bytes) — unmasked ASCON-128A encrypt  (reference, trigger on)
 *   'm' (16 bytes) — masked   ASCON-128A encrypt  (countermeasure, trigger on)
 *
 * In both 'p' and 'm' the plaintext byte array is also used as the nonce,
 * so each trace has a unique nonce. The key is fixed across traces, which
 * is the standard CPA/TVLA setup.
 *
 * For the masked command 'm', the key is re-masked with fresh randomness
 * before every encryption. This ensures that each trace uses independent
 * mask values, which is required for the masking countermeasure to work.
 */

static uint8_t       key[16];    /* raw key bytes, set by 'k' command  */
static masked_uint64_t K0_m;     /* masked key bytes  0-7              */
static masked_uint64_t K1_m;     /* masked key bytes  8-15             */

/* ------------------------------------------------------------------
 * Command 'k': receive 16-byte key.
 * Stores the raw key for the reference implementation.
 * The masked key halves are computed fresh before each 'm' call.
 * ------------------------------------------------------------------ */
uint8_t set_key(uint8_t *k, uint8_t len)
{
    (void)len;
    memcpy(key, k, 16);
    return 0x00;
}

uint8_t measure_unmasked(uint8_t *nonce_in, uint8_t len)
{
    (void)len;
    const uint64_t K0 = LOADBYTES(key, 8);
    const uint64_t K1 = LOADBYTES(key + 8, 8);
    const uint64_t N0 = LOADBYTES(nonce_in, 8);
    const uint64_t N1 = LOADBYTES(nonce_in + 8, 8);

    ascon_state_t s;
    s.x[0] = ASCON_128A_IV;
    s.x[1] = K0; s.x[2] = K1;
    s.x[3] = N0; s.x[4] = N1;

    DWT_CYCCNT = 0;
    uint32_t start = DWT_CYCCNT;
    P12(&s);
    uint32_t stop = DWT_CYCCNT;

    uint32_t cycles = stop - start;
    uint8_t out[4];
    out[0] = (cycles >> 24) & 0xFF;
    out[1] = (cycles >> 16) & 0xFF;
    out[2] = (cycles >>  8) & 0xFF;
    out[3] = (cycles      ) & 0xFF;
    simpleserial_put('r', 4, out);
    return 0x00;
}

uint8_t measure_masked(uint8_t *nonce_in, uint8_t len)
{
    (void)len;
    uint64_t K0_raw = LOADBYTES(key, 8);
    uint64_t K1_raw = LOADBYTES(key + 8, 8);
    mask(K0_m, K0_raw);
    mask(K1_m, K1_raw);

    const uint64_t N0 = LOADBYTES(nonce_in, 8);
    const uint64_t N1 = LOADBYTES(nonce_in + 8, 8);

    masked_ascon_state_t s;
    for (size_t i = 0; i < N_SHARES; i++) s.x[0][i] = 0;
    s.x[0][0] = ASCON_128A_IV;
    masked_uint64_t_copy(s.x[1], K0_m);
    masked_uint64_t_copy(s.x[2], K1_m);
    for (size_t i = 0; i < N_SHARES; i++) s.x[3][i] = 0;
    s.x[3][0] = N0;
    for (size_t i = 0; i < N_SHARES; i++) s.x[4][i] = 0;
    s.x[4][0] = N1;

    DWT_CYCCNT = 0;
    uint32_t start = DWT_CYCCNT;
    masked_P12(&s);
    uint32_t stop = DWT_CYCCNT;

    uint32_t cycles = stop - start;
    uint8_t out[4];
    out[0] = (cycles >> 24) & 0xFF;
    out[1] = (cycles >> 16) & 0xFF;
    out[2] = (cycles >>  8) & 0xFF;
    out[3] = (cycles      ) & 0xFF;
    simpleserial_put('r', 4, out);
    return 0x00;
}

/* ------------------------------------------------------------------
 * Command 'p': unmasked ASCON-128A encrypt.
 * Kept for comparison against the masked version.
 * ------------------------------------------------------------------ */
uint8_t encrypt(uint8_t *pt, uint8_t len)
{
    (void)len;
    uint8_t            ct[32];
    unsigned long long clen = 0;

    trigger_high();
    crypto_aead_encrypt(
        ct, &clen,   /* ciphertext output          */
        pt, 16,      /* plaintext (16 bytes)       */
        NULL, 0,     /* no associated data         */
        NULL,        /* no secret nonce            */
        pt,          /* nonce = plaintext          */
        key          /* raw key                    */
    );
    trigger_low();

    simpleserial_put('r', 16, ct);
    return 0x00;
}

/* ------------------------------------------------------------------
 * Command 'm': masked ASCON-128A encrypt.
 *
 * The key is re-masked before every call so that each trace uses
 * fresh, independent Boolean shares. The trigger encompasses only
 * the masked permutation, not the re-masking step, so the trigger
 * window matches the one used for the unmasked traces.
 * ------------------------------------------------------------------ */
uint8_t masked_encrypt(uint8_t *pt, uint8_t len)
{
    (void)len;
    uint8_t            ct[32];
    unsigned long long clen = 0;

    /*
     * Re-mask the key with fresh randomness before each encryption.
     * mask() draws from the xoshiro256** PRNG seeded by prng_init().
     * This ensures that K0_m and K1_m are statistically independent
     * across traces, which is the core requirement of Boolean masking.
     */
    uint64_t K0_raw = LOADBYTES(key,     8);
    uint64_t K1_raw = LOADBYTES(key + 8, 8);
    mask(K0_m, K0_raw);
    mask(K1_m, K1_raw);

    trigger_high();
    masked_crypto_aead_encrypt(
        ct, &clen,   /* ciphertext output          */
        pt, 16,      /* plaintext (16 bytes)       */
        NULL, 0,     /* no associated data         */
        NULL,        /* no secret nonce            */
        pt,          /* nonce = plaintext          */
        K0_m, K1_m  /* pre-masked key halves      */
    );
    trigger_low();

    simpleserial_put('r', 16, ct);
    return 0x00;
}

/* Command 'i' — masked init-only (P12 + key XOR back).
 * Receives 16-byte nonce. Trigger captures only masked_P12
 * plus the two key XORs — same window as unprotected 'p'.
 * Key is re-masked with fresh randomness before each trace. */
uint8_t masked_init(uint8_t *nonce, uint8_t len)
{
    (void)len;

    /* Fresh masks before every trace */
    uint64_t K0_raw = LOADBYTES(key, 8);
    uint64_t K1_raw = LOADBYTES(key + 8, 8);
    mask(K0_m, K0_raw);
    mask(K1_m, K1_raw);

    /* Load nonce (public) */
    uint64_t N0 = LOADBYTES(nonce,     8);
    uint64_t N1 = LOADBYTES(nonce + 8, 8);

    /* Initialize masked state:
     * public values → share 0 only, others = 0
     * sensitive values → copy from masked key halves */
    masked_ascon_state_t s;
    for (size_t i = 0; i < N_SHARES; i++) s.x[0][i] = 0;
    s.x[0][0] = ASCON_128A_IV;
    masked_uint64_t_copy(s.x[1], K0_m);
    masked_uint64_t_copy(s.x[2], K1_m);
    for (size_t i = 0; i < N_SHARES; i++) s.x[3][i] = 0;
    s.x[3][0] = N0;
    for (size_t i = 0; i < N_SHARES; i++) s.x[4][i] = 0;
    s.x[4][0] = N1;

    trigger_high();
    masked_P12(&s);
    secure_xor_in_place(s.x[3], K0_m);
    secure_xor_in_place(s.x[4], K1_m);
    trigger_low();

    return 0x00;
}

uint8_t masked_init_round1(uint8_t *nonce_in, uint8_t len)
{
    (void)len;

    /* Fresh masks before every trace */
    uint64_t K0_raw = LOADBYTES(key, 8);
    uint64_t K1_raw = LOADBYTES(key + 8, 8);
    mask(K0_m, K0_raw);
    mask(K1_m, K1_raw);

    /* Load nonce (public) */
    uint64_t N0 = LOADBYTES(nonce_in,     8);
    uint64_t N1 = LOADBYTES(nonce_in + 8, 8);

    /* Initialize masked state */
    masked_ascon_state_t s;
    for (size_t i = 0; i < N_SHARES; i++) s.x[0][i] = 0;
    s.x[0][0] = ASCON_128A_IV;
    masked_uint64_t_copy(s.x[1], K0_m);
    masked_uint64_t_copy(s.x[2], K1_m);
    for (size_t i = 0; i < N_SHARES; i++) s.x[3][i] = 0;
    s.x[3][0] = N0;
    for (size_t i = 0; i < N_SHARES; i++) s.x[4][i] = 0;
    s.x[4][0] = N1;

    trigger_high();
    MASKED_ROUND(&s, 0xf0);   /* round 1 only */
    trigger_low();

    /* Unmask x[4] and send output — forces compiler to keep MASKED_ROUND */
    uint64_t out0, out1, out4;
    unmask(&out0, s.x[0]);
    unmask(&out1, s.x[1]);
    unmask(&out4, s.x[4]);
    uint8_t out[24];
    STOREBYTES(out,      out0, 8);
    STOREBYTES(out + 8,  out1, 8);
    STOREBYTES(out + 16, out4, 8);
    simpleserial_put('r', 24, out);
    return 0x00;
}

/* ------------------------------------------------------------------
 * main
 * ------------------------------------------------------------------ */
int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();
    prng_init();

    COREDEBUG_DEMCR |= (1UL << 24);
    DWT_CTRL        |= (1UL << 0);

    simpleserial_init();

    simpleserial_addcmd('k', 16, set_key);
    simpleserial_addcmd('u', 16, encrypt);
    simpleserial_addcmd('m', 16, masked_encrypt);
    simpleserial_addcmd('p', 16, masked_init);
    simpleserial_addcmd('t', 16, measure_unmasked);
    simpleserial_addcmd('s', 16, measure_masked);
    /* Enable the below command, only when we need to acquire just the first round to sse if the CPA attack works on the masked 
       implementation. Spoiler it does not work.*/
    //simpleserial_addcmd('p', 16, masked_init_round1);

    while (1)
        simpleserial_get();

    return 0;
}
