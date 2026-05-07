#ifndef __MASK_H__
#define __MASK_H__

#include <inttypes.h>
#include <stdlib.h>

#ifndef N_SHARES
#define N_SHARES 2
#endif

typedef uint64_t masked_uint64_t[N_SHARES];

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
#endif

#endif
