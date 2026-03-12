#include "hal.h"
#include "simpleserial.h"
#include "ascon.h"
#include "constants.h"
#include "permutations.h"
#include "word.h"
#include <stdint.h>
#include <string.h>

static uint8_t key[16];

/* Command 'k' — receive 16-byte key */
uint8_t set_key(uint8_t *k, uint8_t len)
{
    memcpy(key, k, 16);
    return 0x00;
}

/* Command 'p' — receive 16-byte nonce, run ONLY init phase */
uint8_t init_only(uint8_t *nonce_in, uint8_t len)
{
    uint8_t out[16];

    /* load key and nonce into 64-bit words */
    const uint64_t K0 = LOADBYTES(key, 8);
    const uint64_t K1 = LOADBYTES(key + 8, 8);
    const uint64_t N0 = LOADBYTES(nonce_in, 8);
    const uint64_t N1 = LOADBYTES(nonce_in + 8, 8);

    /* build initial state: IV || K || N */
    ascon_state_t s;
    s.x[0] = ASCON_128A_IV;
    s.x[1] = K0;
    s.x[2] = K1;
    s.x[3] = N0;
    s.x[4] = N1;

    trigger_high();

    /* 12-round permutation */
    P12(&s);

    /* XOR key back into state */
    s.x[3] ^= K0;
    s.x[4] ^= K1;

    trigger_low();

    /* return first 16 bytes of state (rate part) */
    STOREBYTES(out, s.x[0], 8);
    STOREBYTES(out + 8, s.x[1], 8);

    simpleserial_put('r', 16, out);
    return 0x00;
}

int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();
    simpleserial_init();

    simpleserial_addcmd('k', 16, set_key);
    simpleserial_addcmd('p', 16, init_only);

    while(1)
        simpleserial_get();

    return 0;
}
