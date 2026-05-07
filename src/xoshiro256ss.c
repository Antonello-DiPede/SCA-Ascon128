#include <stdio.h>
#include <inttypes.h>
#include "xoshiro256ss.h"

/**
 * @brief state of xoshiro256** random generator
 */
typedef uint64_t xoshiro256ss_state_t[4];

static xoshiro256ss_state_t xoshiro256ss_state;

void xoshiro256ss_seed(const uint64_t s[4]) {
	for(int i = 0; i < 4; i++) {
    xoshiro256ss_state[i] = s[i];
  }
}

uint64_t xoshiro256ss_next() {
	uint64_t *s = xoshiro256ss_state;
	const uint64_t result = rol64(s[1] * 5, 7) * 9;
	const uint64_t t = s[1] << 17;

	s[2] ^= s[0];
	s[3] ^= s[1];
	s[1] ^= s[2];
	s[0] ^= s[3];

	s[2] ^= t;
	s[3] = rol64(s[3], 45);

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
        s0 ^= xoshiro256ss_state[0];
        s1 ^= xoshiro256ss_state[1];
        s2 ^= xoshiro256ss_state[2];
        s3 ^= xoshiro256ss_state[3];
      }
      xoshiro256ss_next();	
    }

  xoshiro256ss_state[0] = s0;
  xoshiro256ss_state[1] = s1;
  xoshiro256ss_state[2] = s2;
  xoshiro256ss_state[3] = s3;
#if VERBOSE != 0
  char str[4 * 17];
  xoshiro256ss_state_t2string(str);
  LOG("\nINFO: xoshiro256ss_state = %s\n", str);
#endif
}

#if VERBOSE != 0
void xoshiro256ss_state_t2string(char *str)
{
  uint64_t_array2string(str, xoshiro256ss_state, 4);
}
#endif
