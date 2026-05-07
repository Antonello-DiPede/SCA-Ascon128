#include <stdio.h>
#include <inttypes.h>

#include "utils.h"
#include "prng.h"
#include "mask.h"

void mask(masked_uint64_t m, const uint64_t v) 
{
  m[0] = (uint64_t) v;
  for(size_t i = 1; i < N_SHARES; ++i)
    m[i] = 0;
  secure_refresh(m);
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, m);
  LOG("\nINFO: mask(%016" PRIx64 ") = %s\n", v, str);
#endif
}

void unmask(uint64_t *v, const masked_uint64_t m)
{
  *v = 0;
  for(size_t i = 0; i < N_SHARES; ++i)
  {
    *v ^= m[i];
  }
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, m);
  LOG("\nINFO: unmask(%s) = %016" PRIx64 "\n", str, *v);
#endif
}

void masked_uint64_t_copy(masked_uint64_t b, const masked_uint64_t a)
{
  for(size_t i = 0; i < N_SHARES; ++i)
  {
    b[i] = a[i];
  }
}

/**
 * @brief recursive refresh of masked value (Battistello et al.)
 *
 * @param[in,out] a        masked value to refresh
 * @param[in]     n_shares number of shares of a
 */
void _secure_refresh(uint64_t *a, const size_t n_shares)
{
  if(n_shares == 1)
  {
    return;
  }
  if(n_shares == 2)
  {
    uint64_t r = prng_next_64();
    a[0] ^= r;
    a[1] ^= r;
    return;
  }
  for(size_t i = 0; i < n_shares / 2; ++i)
  {
    uint64_t r = prng_next_64();
    a[i] ^= r;
    a[n_shares / 2 + i] ^= r;
  }
  _secure_refresh(a, n_shares / 2);
  _secure_refresh(a + n_shares / 2, n_shares - n_shares / 2);

  for(size_t i = 0; i < n_shares / 2; ++i)
  {
    uint64_t r = prng_next_64();
    a[i] ^= r;
    a[n_shares / 2 + i] ^= r;
  }
}

void secure_refresh(masked_uint64_t a)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: refresh(%s) = ", str);
#endif
  _secure_refresh(a, N_SHARES);
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

void secure_not(masked_uint64_t b, const masked_uint64_t a)
{
  b[0] = ~a[0];
  for(size_t i = 1; i < N_SHARES; ++i)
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

void secure_xor(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b)
{
  for(size_t i = 0; i < N_SHARES; ++i)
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

void secure_xor_in_place(masked_uint64_t a, const masked_uint64_t b)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: xor(%s, ", str);
  masked_uint64_t2string(str, b);
  LOG("%s) = ", str);
#endif
  for(size_t i = 0; i < N_SHARES; ++i)
  {
    a[i] ^= b[i];
  }
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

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
      uint64_t r = prng_next_64();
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

void secure_or(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b)
{
  c[0] = ~a[0] & ~b[0];
  for(size_t i = 1; i < N_SHARES; ++i)
  {
    c[i] = a[i] & b[i];
  }
  
  for(size_t j = 1; j < N_SHARES; ++j)
  {
    uint64_t r = prng_next_64();
    c[0] ^= r;
    r ^= ~a[0] & b[j];
    r ^= a[j] & ~b[0];
    c[j] ^= r;
  }

  for(size_t i = 1; i < N_SHARES; ++i)
  {
    for(size_t j = i + 1; j < N_SHARES; ++j)
    {
      uint64_t r = prng_next_64();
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

void secure_left_shift(masked_uint64_t b, const masked_uint64_t a, const uint8_t n)
{
  for(size_t i = 0; i < N_SHARES; ++i)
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

void secure_left_rotate(masked_uint64_t b, const masked_uint64_t a, const uint8_t n)
{
  for(size_t i = 0; i < N_SHARES; ++i)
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

void secure_left_shift_in_place(masked_uint64_t a, const uint8_t n)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: left_shift(%s, %" PRIu8 ") = ", str, n);
#endif
  for(size_t i = 0; i < N_SHARES; ++i)
  {
    a[i] <<= n;
  }
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

void secure_left_rotate_in_place(masked_uint64_t a, const uint8_t n)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: left_rotate(%s, %" PRIu8 ") = ", str, n);
#endif
  for(size_t i = 0; i < N_SHARES; ++i)
  {
    a[i] = (a[i] << n) | (a[i] >> (64 - n));
  }
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

void secure_right_shift(masked_uint64_t b, const masked_uint64_t a, const uint8_t n)
{
  for(size_t i = 0; i < N_SHARES; ++i)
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

void secure_right_rotate(masked_uint64_t b, const masked_uint64_t a, const uint8_t n)
{
  for(size_t i = 0; i < N_SHARES; ++i)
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

void secure_right_shift_in_place(masked_uint64_t a, const uint8_t n)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: right_shift(%s, %" PRIu8 ") = ", str, n);
#endif
  for(size_t i = 0; i < N_SHARES; ++i)
  {
    a[i] >>= n;
  }
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

void secure_right_rotate_in_place(masked_uint64_t a, const uint8_t n)
{
#if VERBOSE != 0
  char str[N_SHARES * 17];
  masked_uint64_t2string(str, a);
  LOG("\nINFO: right_rotate(%s, %" PRIu8 ") = ", str, n);
#endif
  for(size_t i = 0; i < N_SHARES; ++i)
  {
    a[i] = (a[i] >> n) | (a[i] << (64 - n));
  }
#if VERBOSE != 0
  masked_uint64_t2string(str, a);
  LOG("%s\n", str);
#endif
}

#if VERBOSE != 0
void masked_uint64_t2string(char *str, const masked_uint64_t m)
{
  uint64_t_array2string(str, m, N_SHARES);
}
#endif
