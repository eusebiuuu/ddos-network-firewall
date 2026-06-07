# XDP-based DDoS Network Firewall

Bachelor's thesis project implementing a stateless DDoS firewall using Linux XDP (eXpress Data Path) and eBPF. Operates at the NIC driver level — before `sk_buff` allocation — to drop attack traffic with minimal CPU overhead.

Defends against three attack types:
- **SYN Flood** — stateless SYN cookie challenge (Jenkins hash); whitelists IPs that complete the handshake
- **Ping of Death** — drops fragmented ICMP (MF flag or non-zero offset), blocks source IP
- **Smurf Attack** — drops ICMP Echo to broadcast addresses (`*.255`), blocks source IP
- **UDP/ICMP floods** — per-IP rate limiting (UDP: 10,000 pkt/s, ICMP: 100 pkt/s, 1s sliding window)

Benchmarks compare four protection layers: **Baseline**, **nftables** (netdev ingress hook), **tc flower** (clsact qdisc), and **XDP firewall**.

See `diagrams.md` for architecture diagrams.

---

## Dependencies

```bash
# Build tools
sudo apt install clang llvm linux-tools-$(uname -r)   # clang, bpftool

# Runtime (benchmarks)
sudo apt install hping3 iperf3 sysstat nftables iproute2

# Plotting
sudo apt install python3
pip install uv   # or: curl -Ls https://astral.sh/uv/install.sh | sh
```

Kernel requirement: Linux 5.15+ with `CONFIG_BPF=y`, `CONFIG_XDP_SOCKETS=y`.

---

## Build

```bash
cd xdp-firewall
make          # builds: xdp_firewall binary + xdp_pass.bpf.o
make clean    # removes build artifacts
```

Build steps internally:
1. Compiles `libbpf` from `lib/libbpf/src` (static, local)
2. Compiles `src/xdp_firewall.kern.c` → `xdp_firewall.bpf.o` (eBPF bytecode)
3. Generates `xdp_firewall.skel.h` via `bpftool gen skeleton`
4. Compiles `src/xdp_firewall.user.c` → `xdp_firewall` (userspace daemon)
5. Compiles `src/xdp_pass.kern.c` → `xdp_pass.bpf.o` (dummy pass program for veth peers)

---

## Running

All commands must run from `xdp-firewall/` as root.

### 1. Set up the test network

```bash
make testenv
# or: sudo ./scripts/setup_testenv.sh
```

Creates 4 network namespaces connected via a Linux bridge:

| Namespace | Interface    | IP         | Role                        |
|-----------|-------------|------------|-----------------------------|
| attacker  | veth-attacker | 10.0.0.1 | Sends hping3 flood attacks  |
| victim    | veth-victim   | 10.0.0.2 | Target; protection loaded here |
| client    | veth-client   | 10.0.0.3 | Legitimate iperf3 traffic   |
| switch    | br0 (bridge)  | —        | L2 switching between all    |

Also disables TCP syncookies, hardware offloading, and reverse path filtering (required for spoofed-source attacks to work in a netns testbed).

### 2. Attach the XDP firewall manually

```bash
# Load onto victim's interface (runs as foreground daemon, polls stats every 2s)
sudo ip netns exec victim ./xdp_firewall veth-victim

# Remove a blocked IP from the blocklist
sudo ./xdp_firewall --unblock 10.0.0.1
```

### 3. Run benchmarks

```bash
make benchmarks
# or: sudo ./scripts/run_benchmarks.sh
```

Runs each enabled scenario (edit `run_benchmarks.sh` to toggle Baseline / nftables / tc / XDP):
1. Sets up the chosen protection layer on `veth-victim`
2. Starts `iperf3` server on victim
3. Launches 4× parallel `hping3` flood threads from attacker
4. Waits 2 s for SYN backlog saturation
5. Starts `mpstat` CPU monitoring + `iperf3` legitimate client (20 s)
6. Records: CPU SoftIRQ %, goodput (Mbps), raw RX bytes

Results written to `benchmark/results_<scenario>.csv` and `benchmark/iperf_<scenario>.json`.

### 4. Plot results

```bash
make plot
# or: uv run plot_results.py
```

Generates grouped bar charts comparing CPU SoftIRQ %, goodput (Mbps), and raw RX packets across all scenarios.

---

## Debugging

```bash
# Live eBPF trace output (bpf_printk statements — uncomment in kern.c to enable)
sudo cat /sys/kernel/debug/tracing/trace_pipe

# Inspect BPF maps directly
sudo bpftool map show
sudo bpftool map dump name blocklist

# Check XDP program attached to interface
sudo ip netns exec victim ip link show veth-victim
```