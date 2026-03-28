#ifndef __MASK_H__
#define __MASK_H__

#include <inttypes.h>
#include <stdlib.h>

#ifndef N_SHARES
#define N_SHARES 2
#endif

#ifndef N_TESTS
#define N_TESTS 1
#endif

#ifndef PRNG
#define PRNG XOSHIRO
#endif

#if PRNG == XOSHIRO
#define seed(s) xoshiro256ss_seed(s)
#define next(a) xoshiro256ss_next(a)
#define jump(a) xoshiro256ss_jump(a)
#endif

#define TEXTIFY(name) #name

#ifndef VERBOSE
#define VERBOSE 0
#endif

#if VERBOSE != 0
#define LOG(format, ...) printf(format, ##__VA_ARGS__)
#else
#define LOG(format, ...)
#endif

/**
 * @brief left rotate uint64_t by n positions
 *
 * @return      rotated value
 * @param[in] x uint64_t to rotate
 * @param[in] k number of positions to rotate
 */
static inline uint64_t rol64(uint64_t x, size_t n) {
	return (x << n) | (x >> (64 - n));
}

/**
 * @brief state of xoshiro256** random generator
 */
typedef struct {
  uint64_t s[4];  /**< internal state */
  uint64_t count; /**< counter of calls to xoshiro256ss_next() */
} xoshiro256ss_state_t;
typedef uint64_t masked_uint64_t[N_SHARES];

/**
 * @brief the state of the xoshiro256** pseudo-random generator
 */
extern xoshiro256ss_state_t xoshiro256ss_state;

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

/**
 * @brief mask value
 *
 * @param[out] m masked value
 * @param[in]  v value to mask
 */
void mask(masked_uint64_t m, const uint64_t v);

/**
 * @brief unmask masked value
 *
 * @param[out] v pointer to unmasked value
 * @param[in]  m masked value
 */
void unmask(uint64_t *v, const masked_uint64_t m);

/**
 * @brief copy masked value
 *
 * @param[out] b copy of masked value
 * @param[in]  a masked value to copy
 */
void masked_uint64_t_copy(masked_uint64_t b, const masked_uint64_t a);

/**
 * @brief refresh of masked value
 *
 * @param[in,out] a masked value to refresh
 */
void secure_refresh(masked_uint64_t a);

/**
 * @brief bitwise negation of masked value
 *
 * @param[out] b negated masked value
 * @param[in]  a masked value to negate
 */
void secure_not(masked_uint64_t b, const masked_uint64_t a);

/**
 * @brief in place bitwise negation of masked value
 *
 * @param[in,out] a masked value to negate
 */
void secure_not_in_place(masked_uint64_t a);

/**
 * @brief bitwise xor of masked values
 *
 * @param[out] c masked bitwise xor
 * @param[in]  a first masked operand
 * @param[in]  b second masked operand
 */
void secure_xor(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b);

/**
 * @brief in place bitwise xor of masked values
 *
 * @param[in,out] a first masked operand
 * @param[in]     b second masked operand
 */
void secure_xor_in_place(masked_uint64_t a, const masked_uint64_t b);

/**
 * @brief bitwise and of masked values
 *
 * @param[out] c masked bitwise and
 * @param[in]  a first masked operand
 * @param[in]  b second masked operand
 */
void secure_and(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b);

/**
 * @brief bitwise or of masked values
 *
 * @param[out] c masked bitwise or
 * @param[in]  a first masked operand
 * @param[in]  b second masked operand
 */
void secure_or(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b);

/**
 * @brief left shift of masked value
 *
 * @param[out] b left-shifted masked value
 * @param[in]  a masked value to shift
 * @param[in]  n shift amount
 */
void secure_left_shift(masked_uint64_t b, const masked_uint64_t a, const uint8_t n);

/**
 * @brief left rotate of masked value
 *
 * @param[out] b masked left-rotated value
 * @param[in]  a masked value to rotate
 * @param[in]  n rotate amount
 */
void secure_left_rotate(masked_uint64_t b, const masked_uint64_t a, const uint8_t n);

/**
 * @brief in place left shift of masked value
 *
 * @param[in,out] a masked value to shift
 * @param[in]     n shift amount
 */
void secure_left_shift_in_place(masked_uint64_t a, const uint8_t n);

/**
 * @brief in place left rotate of masked value
 *
 * @param[in,out] a masked value to rotate
 * @param[in]     n rotate amount
 */
void secure_left_rotate_in_place(masked_uint64_t a, const uint8_t n);

/**
 * @brief right shift of masked value
 *
 * @param[out] b masked right-shifted value
 * @param[in]  a masked value to shift
 * @param[in]  n shift amount
 */
void secure_right_shift(masked_uint64_t b, const masked_uint64_t a, const uint8_t n);

/**
 * @brief right rotate of masked value
 *
 * @param[out] b masked right-rotated value
 * @param[in]  a masked value to rotate
 * @param[in]  n rotate amount
 */
void secure_right_rotate(masked_uint64_t b, const masked_uint64_t a, const uint8_t n);

/**
 * @brief in place right shift of masked value
 *
 * @param[in,out] a masked value to shift
 * @param[in]     n shift amount
 */
void secure_right_shift_in_place(masked_uint64_t a, const uint8_t n);

/**
 * @brief in place right rotate of masked value
 *
 * @param[in,out] a masked value to rotate
 * @param[in]     n rotate amount
 */
void secure_right_rotate_in_place(masked_uint64_t a, const uint8_t n);

#if VERBOSE != 0
/**
 * @brief convert masked value to hexadecimal string
 * shares are converted to strings of 16 hexadecimal digits and separated by spaces
 *
 * @param[out] str  hexadecimal string
 * @param[in]  m    masked value to convert
 */
void masked_uint64_t2string(char *str, const masked_uint64_t m);

/**
 * @brief convert xoshiro256** state to hexadecimal string
 * array cells are converted to strings of 16 hexadecimal digits and separated by spaces
 *
 * @param[out] str  hexadecimal string
 */
void xoshiro256ss_state_t2string(char *str);
#endif

#endif
