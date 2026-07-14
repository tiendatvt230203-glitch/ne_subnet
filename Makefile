CC     = gcc
CLANG  = clang

CFLAGS = -D_GNU_SOURCE -I. -Iinc -Iinc/core -Iinc/crypto -Iinc/db -I./include -Wall -O2 -mcmodel=medium $(shell pg_config --includedir 2>/dev/null | xargs -I{} echo -I{})
PG_LIBDIR := $(shell pg_config --libdir 2>/dev/null || echo /usr/lib/x86_64-linux-gnu)
LDFLAGS = -Wl,-rpath,'$$ORIGIN/../lib' \
          ./lib/libxdp.so -lbpf -lelf -lz -lpthread -lssl -lcrypto \
          $(PG_LIBDIR)/libpq.so

BPF_CFLAGS     = -O2 -target bpf -g
KERNEL_HEADERS = /usr/include

BIN_DIR = bin
TARGET  = $(BIN_DIR)/network-encryptor

APP_SRC = main.c \
          src/core/main_diag.c \
          src/core/cpu_map.c \
          src/core/interface.c \
          src/core/forwarder.c \
          src/core/crypto_route.c \
          src/core/forwarder_wan.c \
          src/core/forwarder_reload.c \
          src/core/forwarder_crypto_runtime.c \
          src/core/profile_iface_xdp.c \
          src/core/dataplane_util.c \
          src/core/dataplane_local.c \
          src/core/dataplane_wan.c \
          src/core/local_hwaddr.c \
          src/crypto/packet_crypto.c \
          src/crypto/crypto_layer2.c \
          src/core/flow_table.c \
          src/core/fragment.c
APP_OBJ = $(APP_SRC:.c=.o)

DB_SRC = src/db/config.c \
         src/db/db_config.c \
         src/db/db_env.c \
         src/db/db_runtime.c
DB_OBJ = $(DB_SRC:.c=.o)

BPF_SRC = bpf/xdp_redirect.c \
          bpf/xdp_wan_redirect.c
BPF_OBJ = bpf/xdp_redirect.o \
          bpf/xdp_wan_redirect.o

.PHONY: all clean dirs

all: dirs $(BPF_OBJ) $(TARGET)

dirs:
	@mkdir -p $(BIN_DIR)

$(TARGET): $(APP_OBJ) $(DB_OBJ)
	$(CC) -o $@ $(APP_OBJ) $(DB_OBJ) $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

bpf/%.o: bpf/%.c
	$(CLANG) $(BPF_CFLAGS) -I$(KERNEL_HEADERS) -I./include -c $< -o $@

clean:
	rm -rf $(BIN_DIR) src/*.o src/core/*.o src/crypto/*.o src/db/*.o *.o $(BPF_OBJ)