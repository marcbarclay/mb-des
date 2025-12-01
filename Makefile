# TODO write makefile to work with both gcc and clang
CC = gcc

CFLAGS = -Wall -std=c99 -g
# vvv- run various sanitizers independently
CFLAGS += -fsanitize=undefined
#CFLAGS += -fsanitize=address
#CFLAGS += -fsanitize=memory

# vvv- add to enable logging functionality
#CFLAGS += -D _DEBUG_VERBOSE

all: out/des

out/des: src/main.c src/des.h src/util.h
	mkdir -p out/
	$(CC) $(CFLAGS) $^ -o $@

out/des-test: src/test.c src/des.h src/util.h
	mkdir -p out/
	$(CC) $(CFLAGS) $^ -o $@

run: out/des
	./out/des

test: out/des-test
	./out/des-test

clean:
	$(RM) -vf out/*

