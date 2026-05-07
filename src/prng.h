#ifndef __PRNG_H__
#define __PRNG_H__

#include <inttypes.h>
#include <stdlib.h>

typedef enum {PRNG_ZERO, PRNG_DEVURANDOM, PRNG_XOSHIRO256SS} prng_t;

void prng_init(const prng_t prng, const uint64_t seed[4]);
uint64_t prng_amount(void);
void prng_close(void);

uint8_t prng_next_8(void);
uint16_t prng_next_16(void);
uint32_t prng_next_32(void);
uint64_t prng_next_64(void);

#endif
