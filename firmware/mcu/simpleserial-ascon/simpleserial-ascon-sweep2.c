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

/*
 * Capture mode (set via 'r' command):
 *   0 = setup only (no round, no key-dependent code after trigger)
 *   1 = setup + round constant XOR + S-box only
 *   2 = setup + full round 1 (S-box + linear diffusion)
 *   3 = setup + full P12 (all 12 rounds)
 *
 * IMPORTANT: no key-dependent code executes after trigger_low.
 * The remaining rounds are NOT executed — we sacrifice output correctness
 * to guarantee the ADC does not capture any key-dependent leakage outside
 * the intended window.
 */
static uint8_t capture_mode = 3;

/* Round constants for P12 */
static const uint8_t RC[12] = {
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5,
    0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b
};
/* k Command*/
uint8_t set_key(uint8_t *k, uint8_t len)
{
    memcpy(key, k, 16);
    return 0x00;
}
/* r Command*/
uint8_t set_mode(uint8_t *data, uint8_t len)
{
    if (data[0] <= 3)
        capture_mode = data[0];
    return 0x00;
}

/*
 * S-box only (no linear diffusion).
 * Reproduces the substitution layer from round.h.
 */
static void SBOX_ONLY(ascon_state_t* s, uint8_t C) {
    s->x[2] ^= C;
    s->x[0] ^= s->x[4];
    s->x[4] ^= s->x[3];
    s->x[2] ^= s->x[1];
    uint64_t t0 = s->x[0] ^ (~s->x[1] & s->x[2]);
    uint64_t t1 = s->x[1] ^ (~s->x[2] & s->x[3]);
    uint64_t t2 = s->x[2] ^ (~s->x[3] & s->x[4]);
    uint64_t t3 = s->x[3] ^ (~s->x[4] & s->x[0]);
    uint64_t t4 = s->x[4] ^ (~s->x[0] & s->x[1]);
    t1 ^= t0;
    t0 ^= t4;
    t3 ^= t2;
    t2 = ~t2;
    s->x[0] = t0;
    s->x[1] = t1;
    s->x[2] = t2;
    s->x[3] = t3;
    s->x[4] = t4;
}

uint8_t init_sweep(uint8_t *nonce_in, uint8_t len)
{
    uint8_t out[16] = {0};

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

    if (capture_mode == 0) {
        /* mode 0: setup only — nothing else */

    } else if (capture_mode == 1) {
        /* mode 1: S-box of round 1 only */
        SBOX_ONLY(&s, RC[0]);

    } else if (capture_mode == 2) {
        /* mode 2: full round 1 */
        ROUND(&s, RC[0]);

    } else {
        /* mode 3: all 12 rounds + key XOR */
        uint8_t i;
        for (i = 0; i < 12; i++) ROUND(&s, RC[i]);
        s.x[3] ^= K0;
        s.x[4] ^= K1;
    }

    trigger_low();

    /* Return dummy output for modes 0-2, real output for mode 3.
     * Only mode 3 has the complete state. */
    if (capture_mode == 3) {
        STOREBYTES(out, s.x[0], 8);
        STOREBYTES(out + 8, s.x[1], 8);
    }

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
    simpleserial_addcmd('r', 1, set_mode);
    simpleserial_addcmd('p', 16, init_sweep);

    while(1)
        simpleserial_get();

    return 0;
}
