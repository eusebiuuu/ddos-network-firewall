APP = xdp_firewall
SRC_DIR = src

# Local libbpf paths
LIBBPF_SRC = lib/libbpf/src
LIBBPF_DESTDIR = $(abspath $(LIBBPF_SRC)/build)
LIBBPF_OBJ = $(LIBBPF_DESTDIR)/usr/lib/libbpf.a
LIBBPF_INCLUDE = $(LIBBPF_DESTDIR)/usr/include

.PHONY: all clean libbpf plot benchmarks testenv

all: $(APP) $(SRC_DIR)/xdp_pass.bpf.o $(SRC_DIR)/xdp_drop.bpf.o

# Compile the modern libbpf locally and force standard paths
$(LIBBPF_OBJ):
	cd $(LIBBPF_SRC) && $(MAKE) BUILD_STATIC_ONLY=1 DESTDIR=$(LIBBPF_DESTDIR) PREFIX=/usr LIBDIR=/usr/lib install

# Compile the pure pass-only dummy program for benchmarks
$(SRC_DIR)/xdp_pass.bpf.o: $(SRC_DIR)/xdp_pass.kern.c
	clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -c $< -o $@

# Compile the pure drop-only dummy program for benchmarks
$(SRC_DIR)/xdp_drop.bpf.o: $(SRC_DIR)/xdp_drop.kern.c
	clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -c $< -o $@

# Step 1: Compile the kernel eBPF code
$(SRC_DIR)/$(APP).bpf.o: $(SRC_DIR)/$(APP).kern.c vmlinux.h $(SRC_DIR)/common.h
	clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -c $(SRC_DIR)/$(APP).kern.c -o $@

# Step 2: Generate the libbpf skeleton
$(SRC_DIR)/$(APP).skel.h: $(SRC_DIR)/$(APP).bpf.o
	bpftool gen skeleton $< > $@

# Step 3: Compile the user-space daemon, linking our local modern libbpf
$(APP): $(SRC_DIR)/$(APP).user.c $(SRC_DIR)/$(APP).skel.h $(SRC_DIR)/common.h $(LIBBPF_OBJ)
	clang -g -O2 -Wall -I$(SRC_DIR) -I$(LIBBPF_INCLUDE) $< $(LIBBPF_OBJ) -lelf -lz -o $@

plot:
	uv run plot_results.py

benchmarks:
	sudo ./scripts/run_benchmarks.sh

testenv:
	sudo ./scripts/setup_testenv.sh

clean:
	rm -f $(APP) $(SRC_DIR)/*.bpf.o $(SRC_DIR)/*.skel.h
	rm -rf $(LIBBPF_DESTDIR)