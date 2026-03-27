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

typedef struct {
  uint64_t s[4];
  uint64_t count;
} xoshiro256ss_state_t;
typedef uint64_t masked_uint64_t[N_SHARES];

extern xoshiro256ss_state_t xoshiro256ss_state;
void xoshiro256ss_seed(const uint64_t s[4]);
uint64_t xoshiro256ss_next(void);
void xoshiro256ss_jump(void);
void mask(masked_uint64_t m, const uint64_t v);
void unmask(uint64_t *v, const masked_uint64_t m);
void masked_uint64_t_copy(masked_uint64_t b, const masked_uint64_t a);
void secure_refresh (masked_uint64_t a);
void secure_not(masked_uint64_t b, const masked_uint64_t a);
void secure_not_in_place(masked_uint64_t a);
void secure_xor(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b);
void secure_xor_in_place(masked_uint64_t a, const masked_uint64_t b);
void secure_and(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b);
void secure_or(masked_uint64_t c, const masked_uint64_t a, const masked_uint64_t b);
void secure_left_shift(masked_uint64_t b, const masked_uint64_t a, const uint8_t n);
void secure_left_rotate(masked_uint64_t b, const masked_uint64_t a, const uint8_t n);
void secure_left_shift_in_place(masked_uint64_t a, const uint8_t n);
void secure_left_rotate_in_place(masked_uint64_t a, const uint8_t n);
void secure_right_shift(masked_uint64_t b, const masked_uint64_t a, const uint8_t n);
void secure_right_rotate(masked_uint64_t b, const masked_uint64_t a, const uint8_t n);
void secure_right_shift_in_place(masked_uint64_t a, const uint8_t n);
void secure_right_rotate_in_place(masked_uint64_t a, const uint8_t n);

#if VERBOSE != 0
void masked_uint64_t2string(char *str, const masked_uint64_t m);
void xoshiro256ss_state_t2string(char *str);
#endif

#endif
