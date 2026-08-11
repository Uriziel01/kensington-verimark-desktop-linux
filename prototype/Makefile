CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -pedantic
OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl)
OPENSSL_LIBS := $(shell pkg-config --libs openssl)

.PHONY: all test

all: .build/test-kensington-transport .build/test-kensington-session .build/test-kensington-crypto

.build/test-kensington-transport: kensington_transport.c kensington_transport.h test_kensington_transport.c
	mkdir -p .build
	$(CC) $(CFLAGS) -I. kensington_transport.c test_kensington_transport.c -o $@

.build/test-kensington-session: kensington_transport.c kensington_transport.h kensington_session.c kensington_session.h test_kensington_session.c
	mkdir -p .build
	$(CC) $(CFLAGS) -I. kensington_transport.c kensington_session.c test_kensington_session.c -o $@

.build/test-kensington-crypto: test_kensington_crypto.c
	mkdir -p .build
	$(CC) $(CFLAGS) $(OPENSSL_CFLAGS) test_kensington_crypto.c $(OPENSSL_LIBS) -o $@

test: all
	./.build/test-kensington-transport ../tests/fixtures/kensington-redacted-replay.txt
	./.build/test-kensington-session
	./.build/test-kensington-crypto
