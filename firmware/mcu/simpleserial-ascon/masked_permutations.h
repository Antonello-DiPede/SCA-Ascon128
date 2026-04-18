#ifndef MASKED_PERMUTATIONS_H_
#define MASKED_PERMUTATIONS_H_

#include "masked_ascon.h"
#include "masked_round.h"
#include "constants.h"

/*
 * Masked ASCON permutations.
 *
 * These are direct translations of P12() and P8() from permutations.h.
 * Round constants are identical to the unmasked version — they are public
 * values and are XORed into share 0 only inside MASKED_ROUND.
 */

static inline void masked_P12(masked_ascon_state_t *s) {
    MASKED_ROUND(s, 0xf0);
    MASKED_ROUND(s, 0xe1);
    MASKED_ROUND(s, 0xd2);
    MASKED_ROUND(s, 0xc3);
    MASKED_ROUND(s, 0xb4);
    MASKED_ROUND(s, 0xa5);
    MASKED_ROUND(s, 0x96);
    MASKED_ROUND(s, 0x87);
    MASKED_ROUND(s, 0x78);
    MASKED_ROUND(s, 0x69);
    MASKED_ROUND(s, 0x5a);
    MASKED_ROUND(s, 0x4b);
}

static inline void masked_P8(masked_ascon_state_t *s) {
    MASKED_ROUND(s, 0xb4);
    MASKED_ROUND(s, 0xa5);
    MASKED_ROUND(s, 0x96);
    MASKED_ROUND(s, 0x87);
    MASKED_ROUND(s, 0x78);
    MASKED_ROUND(s, 0x69);
    MASKED_ROUND(s, 0x5a);
    MASKED_ROUND(s, 0x4b);
}

#endif /* MASKED_PERMUTATIONS_H_ */