CC      := gcc
CFLAGS  := -O2 -Wall -Wextra -std=c11 -Iinclude
LDFLAGS := -lcrypto -lm

CORE_SRCS := src/crypto.c src/merkle.c src/xattr_tag.c src/vcache.c src/sig_pack.c
CORE_OBJS := $(CORE_SRCS:.c=.o)

all: pqverifs test_pqverifs bench_suite bench_rigorous

%.o: %.c include/pqverifs.h
	$(CC) $(CFLAGS) -c $< -o $@

pqverifs: $(CORE_OBJS) src/pqverifs_cli.o
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

test_pqverifs: $(CORE_OBJS) tests/test_pqverifs.o
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

bench_suite: $(CORE_OBJS) benchmarks/bench_suite.o
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

bench_rigorous: $(CORE_OBJS) benchmarks/bench_rigorous.o
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

test: test_pqverifs
	./test_pqverifs

bench: bench_suite
	./bench_suite

clean:
	rm -f $(CORE_OBJS) src/pqverifs_cli.o tests/test_pqverifs.o benchmarks/bench_suite.o \
	      pqverifs test_pqverifs bench_suite

.PHONY: all test bench clean
