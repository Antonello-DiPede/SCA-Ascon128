#ifndef MASKED_ASCON_H_
#define MASKED_ASCON_H_

#include "mask.h"

/**
 * @brief Masked ASCON state.
 *
 * Each of the 5 state words of the ASCON state is represented as a
 * masked_uint64_t, i.e. an array of N_SHARES 64-bit shares whose
 * bitwise XOR equals the unmasked word.  No unmasked word ever
 * appears in memory while the permutation is running.
 */
typedef struct {
    masked_uint64_t x[5];
} masked_ascon_state_t;

#endif /* MASKED_ASCON_H_ */