# PARAMETERS

N_SHARES   := 2
N_TESTS    := 10
PRNG       := PRNG_XOSHIRO256SS
SEEDS      := 1e480d100d5eb50e 0f0e720c1695092c 2d9e1a0a69465fbf 52603c08ea8f6029
VERBOSE    := 0
BUILD      := build

# COMPILATION FLAGS

CC         := gcc
CFLAGS     := -O3 -Wall -Wextra -I. -DN_SHARES=$(N_SHARES) -DN_TESTS=$(N_TESTS) -DPRNG=$(PRNG) -DVERBOSE=$(VERBOSE)
LDFLAGS    :=
LDLIBS     :=

DEPFLAGS  = -MT $@ -MMD -MP -MF $(BUILD)/$*.d
COMPILE.c = $(CC) $(DEPFLAGS) $(CFLAGS) $(CPPFLAGS) -c

# PHONY TARGETS

.PHONY: test_mask help clean
.DEFAULT_GOAL := help

define HELP_MESSAGE
usage: make [GOAL] [VAR=VAL ...]

GOALS
    help       print this help message (default goal)
    test_mask  build the test_mask executable and run the tests
    clean      delete all generated files

VARIABLES (valid values): current value
    N_SHARES   number of shares, also masking order plus one (>= 2): $(N_SHARES)
    N_TESTS    number of tests to run (positive integer): $(N_TESTS)
    PRNG       pseudo random generator (PRNG_ZERO PRNG_XOSHIRO256SS PRNG_DEVURANDOM): $(PRNG)
    SEEDS      seed for PRNG (four 64 bits hexadecimal numbers): $(SEEDS)
    VERBOSE    enable verbose output (0, 1): $(VERBOSE)
    BUILD      build directory: $(BUILD)

endef
export HELP_MESSAGE

help:
	@printf '%s' "$$HELP_MESSAGE"

test_mask: $(BUILD)/test_mask
	$(BUILD)/test_mask $(SEEDS)

# FILES

SRC     := $(wildcard *.c)
OBJ     := $(patsubst %.c,$(BUILD)/%.o,$(SRC))
DEP     := $(patsubst $(BUILD)/%.o,$(BUILD)/%.d,$(OBJ))

# TARGETS

$(OBJ): $(BUILD)/%.o: %.c $(BUILD)/%.d | $(BUILD)
	$(COMPILE.c) -o $@ $<
	@touch $@

$(BUILD):
	mkdir -p $@

$(DEP):

include $(wildcard $(DEP))

$(BUILD)/test_mask: $(BUILD)/utils.o $(BUILD)/prng.o $(BUILD)/xoshiro256ss.o $(BUILD)/mask.o $(BUILD)/test_mask.o
	$(CC) $(CFLAGS) $(LDFLAGS) $^ -o $@ $(LDLIBS)

clean:
	rm -rf $(BUILD)
