
## An XDP-based Network Firewall Application for Common DDoS Attacks

### Dependencies

- sudo apt install libbpf-dev
- check ebpf setup
- sudo apt install iperf3 sysstat python3-matplotlib python3-pandas
- full setup

- sudo cat /sys/kernel/debug/tracing/trace_pipe


### Disabling Linux Kernel Defence Mechanisms

1. ethtool -K rx off tx off (Checksum Offloading)
    The Problem: Modern network cards try to save CPU by calculating TCP checksums in hardware after the packet leaves the operating system. Because XDP sits between the OS and the hardware, if offloading is ON, XDP intercepts a packet with a blank (0x0000) checksum. If you perform mathematical diffs on a blank checksum, you send a corrupted packet back to the client, and they silently drop it.
    The Fix: Turning this OFF forces the Linux kernel to calculate the real checksum in software. XDP reads the real checksum, modifies it mathematically perfectly, and the client accepts the response.
2. rp_filter=0 (Reverse Path Filtering)
    The Problem: Reverse Path (RP) filtering is a Linux security feature. If a packet arrives from an IP address, but the Linux routing table says "I wouldn't use this cable to send a packet back to that IP", the kernel assumes the IP is spoofed and instantly drops the packet.
    The Fix: Because our hping3 --rand-source attack is generating completely random, spoofed IPs, the attacker's own Linux kernel was dropping the outbound packets before they even hit the virtual cable! Setting this to 0 allows our fake botnet traffic to actually leave the attacker's namespace.
3. tcp_timestamps=0 (Strict RFC 7323 Timestamps)
    The Problem: By default, Linux includes Timestamps in the TCP Options header. When XDP rewrites the SYN into a SYN-ACK, we only rewrite the sequence numbers, leaving the client's timestamp untouched. The client receives a SYN-ACK that looks like it's from the server, but it contains a timestamp formatting that violates TCP protocol rules. The client assumes the packet is a corrupted ghost and drops it.
    The Fix: Turning off timestamps forces the kernel to use a simpler, legacy TCP header. This allows our highly optimized, lightweight XDP program to perfectly forge the response without needing to write a massive, complex block of C code just to parse and strip TCP Options.


### Line that changes everything

- why did the baseline and iptables had perfect goodput
`ip netns exec victim ip route add default via $ATTACKER_IP > /dev/null 2>&1`

### 8Mb vs 10Mb

To prove this definitively, we can swap the client and victim's TCP algorithm from CUBIC to BBR (Bottleneck Bandwidth and Round-trip propagation time).

Unlike CUBIC, BBR does not care about latency or micro-delays. It only slows down if it physically detects missing packets. Because your diagnostics prove there are zero packet drops in the XDP path, BBR will aggressively ignore the CPU jitter and push a flawless 10 Mbps every single time.

The CUBIC Way (Before): The client sends a packet. The CPU is busy generating XDP SYN cookies, so the packet sits in a buffer for 2 milliseconds. CUBIC sees the RTT spike, assumes a router somewhere is dropping packets, and panics, dropping your speed to 8 Mbps.

The BBR Way (Now): The client sends a packet. The CPU is busy, and the packet is delayed by 2 milliseconds. BBR receives the eventual acknowledgment, looks at the math, and says: "The packet was delayed, but it was NOT dropped. The pipe is still physically wide enough." BBR refuses to throttle the transmission window and aggressively shoves the next packets through at the full 10 Mbps rate.









