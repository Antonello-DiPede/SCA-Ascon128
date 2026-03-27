#include <stdio.h>
#include <inttypes.h>
#include "mask.h"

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
 * @brief the state of the xoshiro256** pseudo-random generator
 */
xoshiro256ss_state_t xoshiro256ss_state;

/**
 * @brief initialize state of xoshiro256** pseudo-random generator
 *
 * @param[in] s initial value
 */
void xoshiro256ss_seed(const uint64_t s[4]) {
	for(int i = 0; i < 4; i++) {
    xoshiro256ss_state.s[i] = s[i];
  }
	xoshiro256ss_state.count = 0;
}

/**
 * @brief update state of xoshiro256** pseudo-random generator and return 64 bits random number
 *
 * @return 64 bits random number
 */
uint64_t xoshiro256ss_next() {
	uint64_t *s = xoshiro256ss_state.s;
	const uint64_t result = rol64(s[1] * 5, 7) * 9;
	const uint64_t t = s[1] << 17;

	s[2] ^= s[0];
	s[3] ^= s[1];
	s[1] ^= s[2];
	s[0] ^= s[3];

	s[2] ^= t;
	s[3] = rol64(s[3], 45);

	xoshiro256ss_state.count += 1;

	return result;
}

/**
 * @brief update state of xoshiro256** pseudo-random generator
 * equivalent to 2^128 calls to xoshiro256ss_next()
 */
void xoshiro256ss_jump(void) {
  static const uint64_t jump[] = { 0x180ec6d33cfd0aba, 0xd5a61266f0c9392c, 0xa9582618e03fc9aa, 0x39abdc4529b1661c };

  uint64_t s0 = 0;
  uint64_t s1 = 0;
  uint64_t s2 = 0;
  uint64_t s3 = 0;
  for(int i = 0; i < 4; i++)
    for(int b = 0; b < 64; b++) {
      if (jump[i] & UINT64_C(1) << b) {
        s0 ^= xoshiro256ss_state.s[0];
        s1 ^= xoshiro256ss_state.s[1];
        s2 ^= xoshiro256ss_state.s[2];
        s3 ^= xoshiro256ss_state.s[3];
      }
      next();	
    }

  xoshiro256ss_state.s[0] = s0;
  xoshiro256ss_state.s[1] = s1;
  xoshiro256ss_state.s[2] = s2;
  xoshiro256ss_state.s[3] = s3;
#if VERBOSE != 0
  char str[4 * 17];
  xoshiro256ss_state_t2string(str);
  LOG("\nINFO: xoshiro256ss_state = %s\n", str);
#endif
}

/**
 * @brief mask value
 *
 * @param[out] m masked value
 * @param[in]  v value to mask
 */
void mask (masked_uint64_t m, const uint64_t v) 
{
  m[0] = (uint64_t) v;
  for (size_t i = 1; i < N_SHARES; ++i)
    m[i] = 0;
  secure_refresh (m);
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, m);
  LOG("\nINFO: mask(%016" PRIx64 ") = %s\n", v, str);
#endif
}

/**
 * @brief unmask masked value
 *
 * @param[out] v pointer to unmasked value
 * @param[in]  m masked value
 */
void unmask (uint64_t *v, const masked_uint64_t m)
{
  *v = 0;
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    *v ^= m[i];
  }
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, m);
  LOG("\nINFO: unmask(%s) = %016" PRIx64 "\n", str, *v);
#endif
}

/**
 * @brief copy masked value
 *
 * @param[out] b copy of masked value
 * @param[in]  a masked value to copy
 */
void masked_uint64_t_copy(masked_uint64_t b, const masked_uint64_t a)
{
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    b[i] = a[i];
  }
}

/**
 * @brief recursive refresh of masked value (Battistello et al.)
 *
 * @param[out] a        refreshed masked value
 * @param[in]  a        masked value to refresh
 * @param[in]  n_shares number of shares of a
 */
void _secure_refresh (masked_uint64_t a, const size_t n_shares)
{
  if (n_shares == 2)
  {
    uint64_t r = next ();
    a[0] ^= r;
    a[1] ^= r;
  }
  else
  {
    for (size_t i = 0; i < n_shares / 2; ++i)
    {
      uint64_t r = next ();
      a[i] ^= r;
      a[n_shares / 2 + i] ^= r;
    }
    uint64_t *x = a;
    uint64_t *y = a + (n_shares / 2);

    _secure_refresh (x, n_shares / 2);
    _secure_refresh (y, n_shares - n_shares / 2);

    for (size_t i = 0; i < n_shares / 2; ++i)
    {
      uint64_t r = next ();
      a[i] = r ^ x[i];
      a[n_shares / 2 + i] = r ^ y[i];
    }
  }
}

/**
 * @brief refresh of masked value
 *
 * @param[out] a refreshed masked value
 * @param[in]  a masked value to refresh
 */
void secure_refresh (masked_uint64_t a)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: refresh(%s) = ", str);
#endif
  _secure_refresh (a, N_SHARES);
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

/**
 * @brief bitwise negation of masked value
 *
 * @param[out] b negated masked value
 * @param[in]  a masked value to negate
 */
void secure_not (masked_uint64_t b, const masked_uint64_t a)
{
  b[0] = ~a[0];
  for (size_t i = 1; i < N_SHARES; ++i)
  {
    b[i] = a[i];
  }
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: not(%s) = ", str);
  masked_uint64_t2string(str, b);
  LOG("%s\n", str);
#endif
}

/**
 * @brief in place bitwise negation of masked value
 *
 * @param[out] a negated masked value
 * @param[in]  a masked value to negate
 */
void secure_not_in_place(masked_uint64_t a)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: not(%s) = ", str);
#endif
  a[0] = ~a[0];
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

/**
 * @brief bitwise xor of masked values
 *
 * @param[out] c masked bitwise xor
 * @param[in]  a first masked operand
 * @param[in]  b second masked operand
 */
void secure_xor(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b)
{
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    c[i] = a[i] ^ b[i];
  }
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: xor(%s, ", str);
  masked_uint64_t2string(str, b);
  LOG("%s) = ", str);
  masked_uint64_t2string(str, c);
  LOG("%s\n", str);
#endif
}

/**
 * @brief in place bitwise xor of masked values
 *
 * @param[out] a masked bitwise xor
 * @param[in]  a first masked operand
 * @param[in]  b second masked operand
 */
void secure_xor_in_place(masked_uint64_t a, const masked_uint64_t b)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: xor(%s, ", str);
  masked_uint64_t2string(str, b);
  LOG("%s) = ", str);
#endif
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    a[i] ^= b[i];
  }
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

/**
 * @brief bitwise and of masked values
 *
 * @param[out] c masked bitwise and
 * @param[in]  a first masked operand
 * @param[in]  b second masked operand
 */
void secure_and(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b)
{
  for(size_t i = 0; i < N_SHARES; ++i)
  {
    c[i] = a[i] & b[i];
  }
  
  for(size_t i = 0; i < N_SHARES; ++i)
  {
    for(size_t j = i + 1; j < N_SHARES; ++j)
    {
      uint64_t r = next();
      c[i] ^= r;
      r ^= a[i] & b[j];
      r ^= a[j] & b[i];
      c[j] ^= r;
    }
  }  
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: and(%s, ", str);
  masked_uint64_t2string(str, b);
  LOG("%s) = ", str);
  masked_uint64_t2string(str, c);
  LOG("%s\n", str);
#endif
}

/**
 * @brief bitwise or of masked values
 *
 * @param[out] c masked bitwise or
 * @param[in]  a first masked operand
 * @param[in]  b second masked operand
 */
void secure_or(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b)
{
  c[0] = ~a[0] & ~b[0];
  for(size_t i = 1; i < N_SHARES; ++i)
  {
    c[i] = a[i] & b[i];
  }
  
  for(size_t j = 1; j < N_SHARES; ++j)
  {
    uint64_t r = next();
    c[0] ^= r;
    r ^= ~a[0] & b[j];
    r ^= a[j] & ~b[0];
    c[j] ^= r;
  }

  for(size_t i = 1; i < N_SHARES; ++i)
  {
    for(size_t j = i + 1; j < N_SHARES; ++j)
    {
      uint64_t r = next();
      c[i] ^= r;
      r ^= a[i] & b[j];
      r ^= a[j] & b[i];
      c[j] ^= r;
    }
  }  

  c[0] = ~c[0];
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: or(%s, ", str);
  masked_uint64_t2string(str, b);
  LOG("%s) = ", str);
  masked_uint64_t2string(str, c);
  LOG("%s\n", str);
#endif
}

/**
 * @brief left shift of masked value
 *
 * @param[out] b left-shifted masked value
 * @param[in]  a masked value to shift
 * @param[in]  n shift amount
 */
void secure_left_shift(masked_uint64_t b, const masked_uint64_t a, const uint8_t n)
{
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    b[i] = a[i] << n;
  }
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: left_shift(%s, %" PRIu8 ") = ", str, n);
  masked_uint64_t2string(str, b);
  LOG("%s\n", str);
#endif
}

/**
 * @brief left rotate of masked value
 *
 * @param[out] b masked left-rotated value
 * @param[in]  a masked value to rotate
 * @param[in]  n rotate amount
 */
void secure_left_rotate(masked_uint64_t b, const masked_uint64_t a, const uint8_t n)
{
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    b[i] = (a[i] << n) | (a[i] >> (64 - n));
  }
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: left_rotate(%s, %" PRIu8 ") = ", str, n);
  masked_uint64_t2string(str, b);
  LOG("%s\n", str);
#endif
}

/**
 * @brief in place left shift of masked value
 *
 * @param[out] a masked left-shifted value
 * @param[in]  a masked value to shift
 * @param[in]  n shift amount
 */
void secure_left_shift_in_place(masked_uint64_t a, const uint8_t n)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: left_shift(%s, %" PRIu8 ") = ", str, n);
#endif
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    a[i] <<= n;
  }
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

/**
 * @brief in place left rotate of masked value
 *
 * @param[out] a masked left-rotated value
 * @param[in]  a masked value to rotate
 * @param[in]  n rotate amount
 */
void secure_left_rotate_in_place(masked_uint64_t a, const uint8_t n)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: left_rotate(%s, %" PRIu8 ") = ", str, n);
#endif
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    a[i] = (a[i] << n) | (a[i] >> (64 - n));
  }
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

/**
 * @brief right shift of masked value
 *
 * @param[out] b masked right-shifted value
 * @param[in]  a masked value to shift
 * @param[in]  n shift amount
 */
void secure_right_shift(masked_uint64_t b, const masked_uint64_t a, const uint8_t n)
{
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    b[i] = a[i] >> n;
  }
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: right_shift(%s, %" PRIu8 ") = ", str, n);
  masked_uint64_t2string(str, b);
  LOG("%s\n", str);
#endif
}

/**
 * @brief right rotate of masked value
 *
 * @param[out] b masked right-rotated value
 * @param[in]  a masked value to rotate
 * @param[in]  n rotate amount
 */
void secure_right_rotate(masked_uint64_t b, const masked_uint64_t a, const uint8_t n)
{
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    b[i] = (a[i] >> n) | (a[i] << (64 - n));
  }
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: right_rotate(%s, %" PRIu8 ") = ", str, n);
  masked_uint64_t2string(str, b);
  LOG("%s\n", str);
#endif
}

/**
 * @brief in place right shift of masked value
 *
 * @param[out] a masked right-shifted value
 * @param[in]  a masked value to shift
 * @param[in]  n shift amount
 */
void secure_right_shift_in_place(masked_uint64_t a, const uint8_t n)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: right_shift(%s, %" PRIu8 ") = ", str, n);
#endif
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    a[i] >>= n;
  }
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

/**
 * @brief in place right rotate of masked value
 *
 * @param[out] a masked right-rotated value
 * @param[in]  a masked value to rotate
 * @param[in]  n rotate amount
 */
void secure_right_rotate_in_place(masked_uint64_t a, const uint8_t n)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: right_rotate(%s, %" PRIu8 ") = ", str, n);
#endif
  for (size_t i = 0; i < N_SHARES; ++i)
  {
    a[i] = (a[i] >> n) | (a[i] << (64 - n));
  }
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

#if VERBOSE != 0
/**
 * @brief convert array of uint64_t to hexadecimal string
 * array cells are converted to strings of 16 hexadecimal digits and separated by spaces
 *
 * @param[out] str  hexadecimal string
 * @param[in]  a    array to stringify
 * @param[in]  size number of array cells
 */
void uint64_t_array2string(char *str, const uint64_t *a, const size_t size)
{
  sprintf(str, "%16" PRIx64, a[0]);
  str += 16;
  for (size_t i = 1; i < size; ++i)
  {
    sprintf(str, " %16" PRIx64, a[i]);
    str += 17;
  }
}

/**
 * @brief convert masked value to hexadecimal string
 * shares are converted to strings of 16 hexadecimal digits and separated by spaces
 *
 * @param[out] str  hexadecimal string
 * @param[in]  m    masked value to convert
 */
void masked_uint64_t2string(char *str, const masked_uint64_t m)
{
  uint64_t_array2string(str, m, N_SHARES);
}

/**
 * @brief convert xoshiro256** state to hexadecimal string
 * array cells are converted to strings of 16 hexadecimal digits and separated by spaces
 *
 * @param[out] str  hexadecimal string
 */
void xoshiro256ss_state_t2string(char *str)
{
  uint64_t_array2string(str, xoshiro256ss_state.s, 4);
}
#endif
