#include <stdio.h>
#include <inttypes.h>

#include"xoshiro256ss.h"
#include"prng.h"

// Configurable pseudo random generator.
// The state of the PRNG contains a pool of random bytes which is an array of
// two uint64_t (prng_state.pool). At initialization the pool is populated
// with 8 freshly drawn random bytes. The pool can be seen as a string of 16
// bytes:
//
// MSB  pool[1]  LSB  MSB  pool[0]  LSB
// +-+-+-+-+-+-+-+-+  +-+-+-+-+-+-+-+-+
// |7|6|5|4|3|2|1|0|  |7|6|5|4|3|2|1|0|
// +-+-+-+-+-+-+-+-+  +-+-+-+-+-+-+-+-+
// -------- shifting direction ------->
//
// The next_8, next_16, next_32 and next_64 return the 1, 2, 4 or 8 rightmost
// bytes of pool[0], respectively. The pool is then shifted to the right by 1, 2, 4
// or 8 bytes. After the shift, if the pool contains less than 8 bytes, 8 new
// fresh bytes are drawn, such that the pool always contains between 8 and 16
// bytes. The free positions in the pool are always the leftmost bytes of
// pool[1] and pool[0] always contains 8 random bytes.

// type of random generator state
typedef struct {
  prng_t type;
  uint64_t pool[2];            // Pool of random bytes (up to 16 bytes)
  uint64_t total_byte_counter; // Number of random bytes drawn since initialization
  uint64_t byte_counter;       // Number of random bytes currently in pool
	FILE *urandom_fp;            // File pointer to /dev/urandom
  uint64_t (*next)(void);      // Function that draws 8 fresh bytes
} prng_state_t;

// Random generator state
static prng_state_t prng_state;

// /dev/urandom randomness source
uint64_t devurandom_next();

// Zero randomness, used as non-masked reference for T-tests
uint64_t zero_next();

// Random generator initialization
void prng_init(const prng_t prng, const uint64_t seed[4]) {
  prng_state.type = prng;
  switch(prng) {
    case PRNG_ZERO:
      prng_state.next = &zero_next;
      break;
    case PRNG_XOSHIRO256SS:
      xoshiro256ss_seed(seed);
      prng_state.next = &xoshiro256ss_next;
      break;
    case PRNG_DEVURANDOM:
	    prng_state.urandom_fp = fopen("/dev/urandom", "r");
	    if (prng_state.urandom_fp == NULL) {
        fprintf(stderr, "Fatal error: cannot open /dev/urandom for reading.\n");
		    exit(EXIT_FAILURE);
      }
      prng_state.next = &devurandom_next;
      break;
    default:
      fprintf(stderr, "Fatal error: invalid PRNG choice.\n");
		  exit(EXIT_FAILURE);
      break;
  }
  prng_state.pool[0] = prng_state.next(); // Draw 8 bytes
  prng_state.total_byte_counter = 8;
  prng_state.byte_counter = 8;
}

// Return total number of drawn minus the number of unused random bytes in the
// pool
uint64_t prng_amount(void) {
  return prng_state.total_byte_counter - prng_state.byte_counter;
}

// Close PRNG
void prng_close(void) {
  if(prng_state.type == PRNG_DEVURANDOM) {
    fclose(prng_state.urandom_fp);
  }
}

// Shift the pool by num_bytes bytes to the right. Draw 8 new bytes if there
// are 8 or less bytes in the pool after the shift.
void prng_pool_shift(size_t num_bytes) {
  // Shift pool[0] by num_bytes to the right, the num_bytes rightmost bytes of
  // pool[1] enter on the left.
  prng_state.pool[0] = (prng_state.pool[1] << (64 - 8 * num_bytes)) | (prng_state.pool[0] >> (8 * num_bytes));
  prng_state.pool[1] >>= (8 * num_bytes);   // Shift pool[1] by num_bytes to the right.
  prng_state.byte_counter -= num_bytes;     // num_bytes less random bytes in pool
  if(prng_state.byte_counter <= 8) {        // If less or equal 8 random bytes in pool
    prng_state.pool[1] = prng_state.next(); // Store 8 new random bytes in pool[1]
    // Right shift the new random bytes to fill pool[0].
    prng_state.pool[0] |= (prng_state.pool[1] << (8 * prng_state.byte_counter));
    prng_state.pool[1] >>= (64 - 8 * prng_state.byte_counter);
    prng_state.total_byte_counter += 8;     // Update total number of drawn bytes
    prng_state.byte_counter += 8;           // Update number of random bytes in pool
  }
}

 /**
 * @brief Return a 8b random number
 * 
*/
uint8_t prng_next_8(void) {
  uint8_t r = prng_state.pool[0] & UINT64_C(0xff);

  prng_pool_shift(1);
  return r;
}

 /**
 * @brief Return a 16b random number
 * 
*/
uint16_t prng_next_16(void) {
  uint16_t r = prng_state.pool[0] & UINT64_C(0xffff);

  prng_pool_shift(2);
  return r;
}

 /**
 * @brief Return a 32b random number
 * 
*/
uint32_t prng_next_32(void) {
  uint32_t r = prng_state.pool[0] & UINT64_C(0xffffffff);

  prng_pool_shift(4);
  return r;
}

 /**
 * @brief Return a 64b random number
 * 
*/
uint64_t prng_next_64(void) {
  uint64_t r = prng_state.pool[0];

  prng_pool_shift(8);
  return r;
}

uint64_t devurandom_next() {
	uint64_t res;

	if (fread(&res, 8, 1, prng_state.urandom_fp) != 1) {
    fprintf(stderr, "Fatal error: cannot read /dev/urandom.\n");
		exit(EXIT_FAILURE);
  }
	return res;
}

uint64_t zero_next() {
	return 0;
}
