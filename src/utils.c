#include <stdio.h>

#include "utils.h"

#if VERBOSE != 0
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
#endif
