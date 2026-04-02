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

/* k Command */
uint8_t set_key(uint8_t *k, uint8_t len)
{
    memcpy(key, k, 16);
    return 0x00;
}

uint8_t init_round1(uint8_t *nonce_in, uint8_t len)
{
    const uint64_t K0 = LOADBYTES(key, 8);
    const uint64_t K1 = LOADBYTES(key + 8, 8);
    const uint64_t N0 = LOADBYTES(nonce_in, 8);
    const uint64_t N1 = LOADBYTES(nonce_in + 8, 8);
 
    ascon_state_t s;
    s.x[0] = ASCON_128A_IV;
    s.x[1] = K0;
    s.x[2] = K1;
    s.x[3] = N0;
    s.x[4] = N1;
 
    trigger_high();
    ROUND(&s, 0xf0);   /* round 1 only: S-box + linear diffusion */
    trigger_low();
 
    /* Send real state output - forces compiler to keep ROUND, not optimize it away */
    uint8_t out[24];
    STOREBYTES(out,      s.x[0], 8);
    STOREBYTES(out + 8,  s.x[1], 8);
    STOREBYTES(out + 16, s.x[4], 8);
    simpleserial_put('r', 24, out);
    return 0x00;
}

int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();
    simpleserial_init();

    simpleserial_addcmd('k', 16, set_key);
    simpleserial_addcmd('p', 16, init_round1);

    while(1)
        simpleserial_get();

    return 0;
}
