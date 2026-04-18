#include "hal.h"
#include "simpleserial.h"
#include "crypto_aead.h"
#include "masked_aead.h"
#include "mask.h"
#include "word.h"
#include "prng_init.h"
#include <stdint.h>
#include <string.h>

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

/* ------------------------------------------------------------------
 * main
 * ------------------------------------------------------------------ */
int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();

    /*
     * Seed xoshiro256** from DWT cycle counter and SysTick.
     * Must be called after platform_init() (which enables clocks)
     * and before any masked operation.
     */
    prng_init();

    simpleserial_init();

    simpleserial_addcmd('k', 16, set_key);
    simpleserial_addcmd('p', 16, encrypt);
    simpleserial_addcmd('m', 16, masked_encrypt);

    while (1)
        simpleserial_get();

    return 0;
}
