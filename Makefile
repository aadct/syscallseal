CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11 -D_GNU_SOURCE
PREFIX ?= /usr/local

BUILD_DIR := build
BIN := $(BUILD_DIR)/syscallseal-rt

.PHONY: all clean install

all: $(BIN)

$(BIN): native/syscallseal_rt.c
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $<

install: $(BIN)
	install -m 0755 $(BIN) $(PREFIX)/bin/syscallseal-rt

clean:
	rm -rf $(BUILD_DIR)
