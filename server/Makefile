#
# ethersrv-linux makefile for Linux (GCC)
# http://etherdfs.sourceforge.net
#
# Copyright (C) 2017, 2018 Mateusz Viste
#

CC = gcc
CFLAGS = -O2 -Wall -std=gnu89 -pedantic -Wextra -Wno-long-long -Wno-variadic-macros -Wno-overlength-strings -Wformat-security
LDFLAGS = -s
LDLIBS = -lpcap

# Version is derived from git tags (git describe) unless VERSION is passed in
# (builddocker.sh / the Dockerfile pass it explicitly). Never hardcoded.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo unknown)
CFLAGS += -DPVER=\"$(VERSION)\"

SRC = ethersrv.c fs.c lock.c net_linux.c fsplat_posix.c
HDR = fs.h fsplat.h lock.h debug.h net.h endian_compat.h compat_stdio.h

ethersrv: $(SRC) $(HDR)
	$(CC) $(SRC) -o $@ $(CFLAGS) $(LDFLAGS) $(LDLIBS)

clean:
	rm -f ethersrv *.o

.PHONY: clean
