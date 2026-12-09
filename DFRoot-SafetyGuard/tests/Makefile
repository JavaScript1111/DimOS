CC      ?= cc
CFLAGS  ?= -Wall -Wextra -Werror -std=gnu11 -O2 -g

all: test_kernel_guard

kernel_guard.o: ../kernel_guard.c ../kernel_guard.h
	$(CC) $(CFLAGS) -c $< -o $@

test_kernel_guard: test_kernel_guard.c kernel_guard.o
	$(CC) $(CFLAGS) $^ -o $@

test: test_kernel_guard
	./test_kernel_guard

clean:
	rm -f kernel_guard.o test_kernel_guard

.PHONY: all test clean
