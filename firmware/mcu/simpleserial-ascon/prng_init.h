#ifndef PRNG_INIT_H_
#define PRNG_INIT_H_

/*
 * prng_init: seed the xoshiro256** PRNG from hardware timing sources.
 *
 * The SAM4S has no hardware TRNG. We approximate randomness by reading
 * the ARM Cortex-M4 DWT cycle counter (CYCCNT) and the SysTick current
 * value register (CVR) at multiple points in time, then mixing the
 * readings through splitmix64 to spread entropy before seeding
 * xoshiro256** via mask.h's seed() macro.
 *
 * This is NOT cryptographically secure randomness. It is sufficient for
 * the masking demo as explicitly stated by Prof. Pacalet:
 * "It's not true randomness. It's not cryptographically secure.
 *  But for what we want to try may be sufficient."
 *
 * Call prng_init() once at startup before any masked operation.
 */
void prng_init(void);

#endif /* PRNG_INIT_H_ */
