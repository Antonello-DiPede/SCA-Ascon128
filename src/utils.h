#ifndef __UTILS_H__
#define __UTILS_H__

#include <inttypes.h>
#include <stdlib.h>

#define TEXTIFY(name) #name
#define PRINT_DEFINE(x) printf("%s", TEXTIFY(x))

#ifndef N_TESTS
#define N_TESTS 1
#endif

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

#if VERBOSE != 0
/**
 * @brief convert array of uint64_t to hexadecimal string
 * array cells are converted to strings of 16 hexadecimal digits and separated by spaces
 *
 * @param[out] str  hexadecimal string
 * @param[in]  a    array to stringify
 * @param[in]  size number of array cells
 */
void uint64_t_array2string(char *str, const uint64_t *a, const size_t size);
#endif

#endif
