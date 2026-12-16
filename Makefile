CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11

all: bin/filter_c

bin/filter_c: src/filter_c.c
	mkdir -p bin
	$(CC) $(CFLAGS) -o $@ $<
	printf '{"compiler": "%s", "flags": "%s"}\n' "$$($(CC) --version | head -1)" "$(CFLAGS)" > bin/build_info.json

clean:
	rm -rf bin
.PHONY: all clean
