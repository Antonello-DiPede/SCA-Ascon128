#include "utils.h"
#include "prng.h"
#include "mask.h"
#include "minunit/minunit.h"

#ifndef PRNG
#define PRNG PRNG_XOSHIRO256SS
#endif

uint64_t x, y, z, n;
masked_uint64_t a, b, c;

void test_setup(void) {
  x = prng_next_64();
  y = prng_next_64();
  n = prng_next_64() % 64;
  mask(a, x);
  mask(b, y);
}

void test_teardown(void) {
}

MU_TEST(test_mask_unmask) {
  unmask(&z, a);
	mu_check(x == z);
}

MU_TEST(test_not) {
  secure_not(c, a);
  unmask(&z, c);
	mu_check(z == ~x);
}

MU_TEST(test_not_in_place) {
  masked_uint64_t_copy(c, a);
  secure_not_in_place(c);
  unmask(&z, c);
	mu_check(z == ~x);
}

MU_TEST(test_xor) {
  secure_xor(c, a, b);
  unmask(&z, c);
	mu_check(z == (x ^ y));
}

MU_TEST(test_xor_in_place) {
  masked_uint64_t_copy(c, a);
  secure_xor_in_place(c, b);
  unmask(&z, c);
	mu_check(z == (x ^ y));
}

MU_TEST(test_and) {
  secure_and(c, a, b);
  unmask(&z, c);
	mu_check(z == (x & y));
}

MU_TEST(test_or) {
  secure_or(c, a, b);
  unmask(&z, c);
	mu_check(z == (x | y));
}

MU_TEST(test_left_shift) {
  secure_left_shift(c, a, n);
  unmask(&z, c);
	mu_check(z == x << n);
}

MU_TEST(test_left_shift_in_place) {
  masked_uint64_t_copy(c, a);
  secure_left_shift_in_place(c, n);
  unmask(&z, c);
	mu_check(z == x << n);
}

MU_TEST(test_left_rotate) {
  secure_left_rotate(c, a, n);
  unmask(&z, c);
	mu_check(z == (x << n | x >> (64 - n)));
}

MU_TEST(test_left_rotate_in_place) {
  masked_uint64_t_copy(c, a);
  secure_left_rotate_in_place(c, n);
  unmask(&z, c);
	mu_check(z == (x << n | x >> (64 - n)));
}

MU_TEST(test_right_shift) {
  secure_right_shift(c, a, n);
  unmask(&z, c);
	mu_check(z == x >> n);
}

MU_TEST(test_right_shift_in_place) {
  masked_uint64_t_copy(c, a);
  secure_right_shift_in_place(c, n);
  unmask(&z, c);
	mu_check(z == x >> n);
}

MU_TEST(test_right_rotate) {
  secure_right_rotate(c, a, n);
  unmask(&z, c);
	mu_check(z == (x >> n | x << (64 - n)));
}

MU_TEST(test_right_rotate_in_place) {
  masked_uint64_t_copy(c, a);
  secure_right_rotate_in_place(c, n);
  unmask(&z, c);
	mu_check(z == (x >> n | x << (64 - n)));
}

MU_TEST_SUITE(test_mask) {
  printf("\nINFO: testing mask and unmask:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_mask_unmask);
  printf("\nINFO: testing secure_not:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_not);
  printf("\nINFO: testing secure_not_in_place:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_not_in_place);
  printf("\nINFO: testing secure_xor:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_xor);
  printf("\nINFO: testing secure_xor_in_place:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_xor_in_place);
  printf("\nINFO: testing secure_and:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_and);
  printf("\nINFO: testing secure_or:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_or);
  printf("\nINFO: testing secure_left_shift:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_left_shift);
  printf("\nINFO: testing secure_left_shift_in_place:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_left_shift_in_place);
  printf("\nINFO: testing secure_left_rotate:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_left_rotate);
  printf("\nINFO: testing secure_left_rotate_in_place:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_left_rotate_in_place);
  printf("\nINFO: testing secure_right_shift:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_right_shift);
  printf("\nINFO: testing secure_right_shift_in_place:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_right_shift_in_place);
  printf("\nINFO: testing secure_right_rotate:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_right_rotate);
  printf("\nINFO: testing secure_right_rotate_in_place:\n");
  for(int i = 0; i < N_TESTS; i++) MU_RUN_TEST(test_right_rotate_in_place);
}

int main(int argc, char *argv[]) {
  if(argc != 5)
  {
    fprintf(stderr, "usage: %s S0 S1 S2 S3\n", argv[0]);
    fprintf(stderr, "  S0 S1 S2 S3: hexadecimal 64 bits xoshiro256** seeds\n");
    fprintf(stderr, "example: fedcba9876543210 1 2 3\n");
    exit(1);
  }
  printf("\nTESTS PARAMETERS : \n");
  printf("  - N_SHARES: %d\n", N_SHARES);
  printf("  - N_TESTS:  %d\n", N_TESTS);
  printf("  - PRNG:     "); PRINT_DEFINE(PRNG); printf("\n");
  printf("  - SEEDS:    %s %s %s %s\n\n", argv[1], argv[2], argv[3], argv[4]);
  
  uint64_t seed[4];
  for(int i = 0; i < 4; i++)
  {
    sscanf(argv[i + 1], "%" SCNx64, &seed[i]);
  }
	prng_init(PRNG, seed);

  MU_SUITE_CONFIGURE(test_setup, test_teardown);
	MU_RUN_SUITE(test_mask);
	MU_REPORT();

  printf("Total randomness consumption: %" PRIu64 " bytes\n", prng_amount());
  prng_close();
	return MU_EXIT_CODE;
}
