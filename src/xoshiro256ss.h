#ifndef __XOSHIRO256SS_H__
#define __XOSHIRO256SS_H__

#include <inttypes.h>
#include <stdlib.h>
#include "utils.h"

/**
 * @brief initialize state of xoshiro256** pseudo-random generator
 *
 * @param[in] s initial value
 */
void xoshiro256ss_seed(const uint64_t s[4]);

/**
 * @brief update state of xoshiro256** pseudo-random generator and return 64 bits random number
 *
 * @return 64 bits random number
 */
uint64_t xoshiro256ss_next(void);

/**
 * @brief update state of xoshiro256** pseudo-random generator
 * equivalent to 2^128 calls to xoshiro256ss_next()
 */
void xoshiro256ss_jump(void);

#if VERBOSE != 0
/**
 * @brief convert xoshiro256** state to hexadecimal string
 * array cells are converted to strings of 16 hexadecimal digits and separated by spaces
 *
 * @param[out] str  hexadecimal string
 */
void xoshiro256ss_state_t2string(char *str);
#endif

#endif
