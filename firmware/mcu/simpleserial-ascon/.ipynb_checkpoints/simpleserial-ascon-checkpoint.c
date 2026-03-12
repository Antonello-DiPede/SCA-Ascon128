#include "hal.h"
#include "simpleserial.h"
#include "crypto_aead.h"
#include <stdint.h>
#include <string.h>

static uint8_t key[16];
static uint8_t nonce[16];

/* Command 'k' — receive 16-byte key */
uint8_t set_key(uint8_t *k, uint8_t len)
{
    memcpy(key, k, 16);
    return 0x00;
}

/* Command 'n' — receive 16-byte nonce */
uint8_t set_nonce(uint8_t *n, uint8_t len)
{
    memcpy(nonce, n, 16);
    return 0x00;
}

uint8_t encrypt(uint8_t *pt, uint8_t len)
{
    uint8_t ct[32];
    unsigned long long clen = 0;

    trigger_high();
    crypto_aead_encrypt(
        ct, &clen,   /* ciphertext */
        pt, 16,     /* plaintext */
        NULL, 0,    /* associate data */
        NULL,       /* private nonce */
        pt,         /* nonce = plaintext (different for each trace) */
        key
    );
    trigger_low();

    simpleserial_put('r', 16, ct);
    return 0x00;
}

int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();
    simpleserial_init();

    simpleserial_addcmd('k', 16, set_key);
    simpleserial_addcmd('p', 16, encrypt);  /* only 'k' e 'p' */

    while(1)
        simpleserial_get();

    return 0;
}
