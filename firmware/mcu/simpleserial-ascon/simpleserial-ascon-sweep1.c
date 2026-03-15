#include "hal.h"
#include "simpleserial.h"
#include "ascon.h"
#include "constants.h"
#include "permutations.h"
#include "word.h"
#include "round.h"
#include <stdint.h>
#include <string.h>

static uint8_t key[16];
static uint8_t num_rounds = 12;  /* default: full P12 */

/* Command 'k' — receive 16-byte key */
uint8_t set_key(uint8_t *k, uint8_t len)
{
    memcpy(key, k, 16);
    return 0x00;
}

/* Command 'r' — set number of rounds to capture (1-12) */
uint8_t set_rounds(uint8_t *data, uint8_t len)
{
    if (data[0] >= 1 && data[0] <= 12)
        num_rounds = data[0];
    return 0x00;
}

/* Round constants for P12 (rounds 1-12) */
static const uint8_t RC[12] = {
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5,
    0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b
};

/* Command 'p' — receive 16-byte nonce, run init with trigger-low sweep */
uint8_t init_sweep(uint8_t *nonce_in, uint8_t len)
{
    uint8_t out[16];

    /* load key and nonce */
    const uint64_t K0 = LOADBYTES(key, 8);
    const uint64_t K1 = LOADBYTES(key + 8, 8);
    const uint64_t N0 = LOADBYTES(nonce_in, 8);
    const uint64_t N1 = LOADBYTES(nonce_in + 8, 8);

    /* build initial state */
    ascon_state_t s;
    s.x[0] = ASCON_128A_IV;
    s.x[1] = K0;
    s.x[2] = K1;
    s.x[3] = N0;
    s.x[4] = N1;

    trigger_high();

    /* execute rounds one by one, stop capturing after num_rounds */
    uint8_t i;
    for (i = 0; i < num_rounds; i++) {
        ROUND(&s, RC[i]);
    }

    trigger_low();

    /* finish remaining rounds (outside trigger window) */
    for (; i < 12; i++) {
        ROUND(&s, RC[i]);
    }

    /* XOR key back */
    s.x[3] ^= K0;
    s.x[4] ^= K1;

    /* return first 16 bytes of state */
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
    simpleserial_addcmd('r', 1, set_rounds);
    simpleserial_addcmd('p', 16, init_sweep);

    while(1)
        simpleserial_get();

    return 0;
}
