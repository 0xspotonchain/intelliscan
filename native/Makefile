# IntelliScan Hybrid native engine 🦞 v2.1.0
# -march=native: rebuild on each machine (binary is VM/CPU-specific).
# v2.1.0: AVX-512 IFMA 8-lane path (runtime CPUID check, scalar fallback;
# INTELLISCAN_NO_IFMA=1 forces scalar). Sandbox VM only.
# INTELLISCAN_OPENSSL_SHA256 uses OpenSSL SHA256_Transform (SHA-NI assembly
# where the CPU supports it). Without libcrypto headers, build scalar:
#   make SCALAR=1
CC ?= clang
CFLAGS ?= -O3 -march=native -Wall -Wextra -Wno-deprecated-declarations
ifeq ($(SCALAR),1)
  LDLIBS =
else
  CFLAGS += -DINTELLISCAN_OPENSSL_SHA256
  LDLIBS = -lcrypto
endif

intelliscan-native: intelliscan-native.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

test: intelliscan-native
	node test-hybrid.mjs

bench: intelliscan-native
	node orchestrator.mjs --benchmark --seconds 20 --threads 1

clean:
	rm -f intelliscan-native
.PHONY: test bench clean
