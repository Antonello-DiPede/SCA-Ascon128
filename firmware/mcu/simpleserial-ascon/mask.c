#include <stdio.h>
#include <inttypes.h>
#include "mask.h"

xoshiro256ss_state_t xoshiro256ss_state;

void xoshiro256ss_seed(const uint64_t s[4]) {
	for(int i = 0; i < 4; i++) {
    xoshiro256ss_state.s[i] = s[i];
  }
	xoshiro256ss_state.count = 0;
}

__attribute__((noinline))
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

void xoshiro256ss_jump(void) {
  static const uint64_t jump[] = { 0x180ec6d33cfd0aba, 0xd5a61266f0c9392c, 0xa9582618e03fc9aa, 0x39abdc4529b1661c };

  uint64_t s0 = 0;
  uint64_t s1 = 0;
  uint64_t s2 = 0;
  uint64_t s3 = 0;
  for(int i = 0; i < 4; i++)
    for(int b = 0; b < 64; b++) {
      if(jump[i] & UINT64_C(1) << b) {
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
    uint64_t r = next();
    a[0] ^= r;
    a[1] ^= r;
    return;
  }
  for(size_t i = 0; i < n_shares / 2; ++i)
  {
    uint64_t r = next();
    a[i] ^= r;
    a[n_shares / 2 + i] ^= r;
  }
  _secure_refresh(a, n_shares / 2);
  _secure_refresh(a + n_shares / 2, n_shares - n_shares / 2);

  for(size_t i = 0; i < n_shares / 2; ++i)
  {
    uint64_t r = next();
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

/*
 * secure_and — ISW AND gadget for N_SHARES = 2, ARM Cortex-M4 (Thumb-2).
 *
 * Root cause of the first-order TVLA leak (samples ~36000-39500):
 *   In the C version compiled with -O3, the instruction
 *     LDRD r3, r4, [r1, #8]          ; load a[1]_lo, a[1]_hi
 *   immediately follows
 *     STR  r3, [r0, #4]              ; store c[0]_hi = a[0]_hi & b[0]_hi
 *   The register transition leaks HD(a[0]_hi & b[0]_hi, a[1]_lo),
 *   which is key-dependent (E[HD|K=0]=0.25, E[HD|K=1]=0.75).
 *
 * Fix: explicit MOVS Rx, #0 between share-0 and share-1 computations.
 *   The transition becomes HD(share0_value, 0) = HW(share0_value),
 *   which is independent of share-1 and uniform over the key.
 *
 * Randomness is fetched by calling xoshiro256ss_next() (marked noinline)
 * BEFORE any share data enters registers, so no share is in the register
 * file when the PRNG runs.
 *
 * Register map (callee-saved frame, untouched by bl):
 *   r4 = c_ptr   r5 = a_ptr   r6 = b_ptr
 *   r8 = r_lo    r9 = r_hi    (randomness)
 *   r0-r3 = work registers, explicitly zeroed between share-0 and share-1
 *
 * Memory layout (N_SHARES=2, uint64_t each share = 2x uint32_t):
 *   a[0]: [r5+0]=lo  [r5+4]=hi
 *   a[1]: [r5+8]=lo  [r5+12]=hi
 *   (same for b at r6, c at r4)
 */

#if defined(__ARM_ARCH_7EM__) && (N_SHARES == 2)

__attribute__((naked))
void secure_and(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b)
{
    __asm__ (
    ".syntax unified                    \n\t"

    /* Prologue: save callee-saved regs.
     * Parameters at entry (AAPCS): r0=c, r1=a, r2=b.                  */
    "push    {r4-r11, lr}               \n\t"
    "mov     r4, r0                     \n\t"  /* r4 = c_ptr            */
    "mov     r5, r1                     \n\t"  /* r5 = a_ptr            */
    "mov     r6, r2                     \n\t"  /* r6 = b_ptr            */

    /* ----------------------------------------------------------------- */
    /* Get randomness FIRST — no share data in any register yet.         */
    /* bl clobbers r0-r3, r12, lr; r4-r11 are preserved by AAPCS.       */
    /* ----------------------------------------------------------------- */
    "bl      xoshiro256ss_next          \n\t"  /* r0=r_lo, r1=r_hi      */
    "mov     r8, r0                     \n\t"  /* r8 = r_lo             */
    "mov     r9, r1                     \n\t"  /* r9 = r_hi             */

    /* ----------------------------------------------------------------- */
    /* Phase 1: c[0] = (a[0] & b[0]) ^ r                                */
    /* Randomness applied immediately after AND — no unprotected window. */
    /* ----------------------------------------------------------------- */
    "ldrd    r0, r1, [r5]               \n\t"  /* r0=a0_lo, r1=a0_hi    */
    "ldrd    r2, r3, [r6]               \n\t"  /* r2=b0_lo, r3=b0_hi    */
    "and     r0, r0, r2                 \n\t"  /* r0 = a0_lo & b0_lo    */
    "and     r1, r1, r3                 \n\t"  /* r1 = a0_hi & b0_hi    */
    "eor     r0, r0, r8                 \n\t"  /* r0 ^= r_lo            */
    "eor     r1, r1, r9                 \n\t"  /* r1 ^= r_hi            */
    "strd    r0, r1, [r4]               \n\t"  /* store c[0]            */

    /* ----------------------------------------------------------------- */
    /* ZERO all registers that held share-0 of a or b.                   */
    /* Transition: share0_value -> 0.  HW only, no cross-share HD.       */
    /* ----------------------------------------------------------------- */
    "movs    r0, #0                     \n\t"
    "movs    r1, #0                     \n\t"
    "movs    r2, #0                     \n\t"
    "movs    r3, #0                     \n\t"

    /* ----------------------------------------------------------------- */
    /* Phase 2: r ^= a[0] & b[1]                                         */
    /* Reload a[0] from memory (registers are clean after zero above).   */
    /* ----------------------------------------------------------------- */
    "ldrd    r0, r1, [r5]               \n\t"  /* r0=a0_lo, r1=a0_hi    */
    "ldrd    r2, r3, [r6, #8]           \n\t"  /* r2=b1_lo, r3=b1_hi    */
    "and     r2, r0, r2                 \n\t"  /* r2 = a0_lo & b1_lo    */
    "and     r3, r1, r3                 \n\t"  /* r3 = a0_hi & b1_hi    */
    "eor     r8, r8, r2                 \n\t"  /* r_lo ^= a0_lo & b1_lo */
    "eor     r9, r9, r3                 \n\t"  /* r_hi ^= a0_hi & b1_hi */

    /* ----------------------------------------------------------------- */
    /* ZERO before loading share-1 of a.                                  */
    /* After this point, no share-0 value survives in any register.      */
    /* ----------------------------------------------------------------- */
    "movs    r0, #0                     \n\t"
    "movs    r1, #0                     \n\t"
    "movs    r2, #0                     \n\t"
    "movs    r3, #0                     \n\t"

    /* ----------------------------------------------------------------- */
    /* Phase 3: r ^= a[1] & b[0]                                         */
    /* a[1] enters registers only now, after the zero barrier.           */
    /* ----------------------------------------------------------------- */
    "ldrd    r0, r1, [r5, #8]           \n\t"  /* r0=a1_lo, r1=a1_hi    */
    "ldrd    r2, r3, [r6]               \n\t"  /* r2=b0_lo, r3=b0_hi    */
    "and     r2, r0, r2                 \n\t"  /* r2 = a1_lo & b0_lo    */
    "and     r3, r1, r3                 \n\t"  /* r3 = a1_hi & b0_hi    */
    "eor     r8, r8, r2                 \n\t"  /* r_lo ^= a1_lo & b0_lo */
    "eor     r9, r9, r3                 \n\t"  /* r_hi ^= a1_hi & b0_hi */
    "movs    r2, #0                     \n\t"  /* zero cross-term tmps  */
    "movs    r3, #0                     \n\t"
    /* r0=a1_lo, r1=a1_hi kept for Phase 4 — no share-0 in any register */

    /* ----------------------------------------------------------------- */
    /* Phase 4: c[1] = (a[1] & b[1]) ^ r                                 */
    /* ----------------------------------------------------------------- */
    "ldrd    r2, r3, [r6, #8]           \n\t"  /* r2=b1_lo, r3=b1_hi    */
    "and     r0, r0, r2                 \n\t"  /* r0 = a1_lo & b1_lo    */
    "and     r1, r1, r3                 \n\t"  /* r1 = a1_hi & b1_hi    */
    "eor     r0, r0, r8                 \n\t"  /* r0 ^= r_lo            */
    "eor     r1, r1, r9                 \n\t"  /* r1 ^= r_hi            */
    "strd    r0, r1, [r4, #8]           \n\t"  /* store c[1]            */

    /* Epilogue: restore and return */
    "pop     {r4-r11, pc}               \n\t"
    );
}

#else  /* C fallback for N_SHARES != 2 or non-Cortex-M4 */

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
#endif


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
  for(size_t i = 1; i < size; ++i)
  {
    sprintf(str, " %16" PRIx64, a[i]);
    str += 17;
  }
}

void masked_uint64_t2string(char *str, const masked_uint64_t m)
{
  uint64_t_array2string(str, m, N_SHARES);
}

void xoshiro256ss_state_t2string(char *str)
{
  uint64_t_array2string(str, xoshiro256ss_state.s, 4);
}
#endif
