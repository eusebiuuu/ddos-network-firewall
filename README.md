# DDoS Network Firewall

- Give it a name & rename repo
- ICMP flood attacks
- SYN flood attacks
- UDP flood attacks


### Writing advice

- Find papers for the addressed topics
- check the chat info
- Start with the actual body then introduction
- no links in bibliography
- the beginning and the end are the most important
- Papers sections ordering: summary, concluzii, rezultate, metodologie, introducere
- Beamer presentation
- Use Pseudocode to explain stuff instead of words

1. Introducere: motivație, scop, obiective, notații, organizarea lucrării, git repo, overleaf project
2. Stadiu actual: metode, algoritmi, tehnologii existente ce au legătura cu tema lucrării
3. Metodologie: metodele alese din stadiu actual, cum le-ați legat, algoritm rezultat
4. Implementare: limbaje, tehnologii alese pentru implementarea metodologiei.
5. Rezultate: experimente, comparații cu metode din stadiu actual, evaluarea performanței
6. Concluzii și direcții viitoare: ce ați făcut și ce nu ați apucat să faceți, limitări ale soluției propuse


### Dependencies

- sudo apt install libbpf-dev
- check ebpf setup
- sudo apt install iperf3 sysstat python3-matplotlib python3-pandas
- full setup

### Notions

Hardware Checksum Offloading: In modern Linux, network drivers (including the veth virtual cables we are using) are optimized to let the physical network card calculate the TCP checksum after the packet leaves the CPU.

### To Read and Cite

- https://docs.google.com/document/d/1dcS734kP9SNQB3BWym8vjwciQTQ6IANR7vHMysSHt1k/edit?tab=t.0
- https://github.com/eunomia-bpf/bpf-developer-tutorial
- https://linux-kernel-labs.github.io/refs/heads/master/labs/networking.html
- Beej's Guide to Network Programming
- Brendan Gregg’s Blog: He is the guru of Linux performance. Look for his articles on BPF Performance Tools.
- https://github.com/qmonnet/awesome-ebpf?tab=readme-ov-file#projects-related-to-ebpf
- Penkov et al. (2020) — "Issuing SYN Cookies in XDP" — primary reference for Phase 3
- Hoiland-Jorgensen et al. (2018) — "The eXpress Data Path" — foundational XDP paper
- Cloudflare L4Drop blog post — real-world validation of the same approach
- LiteFlow (2022) — motivates the decoupled control/fast-path split
- eBPF: https://docs.cilium.io/en/stable/reference-guides/bpf/
- Check Dino book
- Little book of Semaphores


You have just stumbled into the most infamous, undocumented trap in eBPF networking: The veth XDP_TX Peer Quirk.
The "Aha!" Moment: How Virtual Cables Work
In Linux, a veth pair is literally a tube. When your XDP firewall on veth-victim executes XDP_TX, it bypasses the entire standard Linux network stack and attempts to shove a raw, unformatted memory frame directly into the hardware receive ring (RX ring) of the peer interface (veth-attacker).
Here is the fatal flaw: If veth-attacker does not have an XDP program loaded, its receive ring isn't configured to understand raw XDP frames. It expects normal kernel skb packets. When it sees your raw XDP frame flying out of the tube, it panics and drops it at the driver level before tcpdump can even see it!


- (Note: sysstat provides the mpstat command, which is the industry standard for measuring CPU interrupt loads).

"To measure the baseline overhead of the eBPF Virtual Machine, a minimal XDP program returning XDP_PASS was attached directly via the kernel's ip link utility. The user-space control daemon was intentionally omitted during this specific scenario to prevent user-space polling mechanisms from skewing the CPU softirq measurements."

You have discovered a fundamental quirk of implementing SYN cookies entirely in XDP: We broke the Linux TCP State Machine. iperf3 uses TCP port 5201 to establish a legitimate control connection. In our Phase 3 code, we told XDP to intercept ALL TCP SYN packets. ---> SYN Authentication via RST


- maps & objects pinning & multiple terminals sessions
- skeleton is the ebpf API that helps the daemon communicate with the eBPF program




1. ethtool -K rx off tx off (Checksum Offloading)
    The Problem: Modern network cards try to save CPU by calculating TCP checksums in hardware after the packet leaves the operating system. Because XDP sits between the OS and the hardware, if offloading is ON, XDP intercepts a packet with a blank (0x0000) checksum. If you perform mathematical diffs on a blank checksum, you send a corrupted packet back to the client, and they silently drop it.
    The Fix: Turning this OFF forces the Linux kernel to calculate the real checksum in software. XDP reads the real checksum, modifies it mathematically perfectly, and the client accepts the response.
2. rp_filter=0 (Reverse Path Filtering)
    The Problem: Reverse Path (RP) filtering is a Linux security feature. If a packet arrives from an IP address, but the Linux routing table says "I wouldn't use this cable to send a packet back to that IP", the kernel assumes the IP is spoofed and instantly drops the packet.
    The Fix: Because our hping3 --rand-source attack is generating completely random, spoofed IPs, the attacker's own Linux kernel was dropping the outbound packets before they even hit the virtual cable! Setting this to 0 allows our fake botnet traffic to actually leave the attacker's namespace.
3. tcp_timestamps=0 (Strict RFC 7323 Timestamps)
    The Problem: By default, Linux includes Timestamps in the TCP Options header. When XDP rewrites the SYN into a SYN-ACK, we only rewrite the sequence numbers, leaving the client's timestamp untouched. The client receives a SYN-ACK that looks like it's from the server, but it contains a timestamp formatting that violates TCP protocol rules. The client assumes the packet is a corrupted ghost and drops it.
    The Fix: Turning off timestamps forces the kernel to use a simpler, legacy TCP header. This allows our highly optimized, lightweight XDP program to perfectly forge the response without needing to write a massive, complex block of C code just to parse and strip TCP Options.


1. Why did XDP_Pass have so little CPU usage? (The Offloading Paradox)
At first glance, seeing 1.79% CPU for XDP_Pass looks like a victory. But look at the Goodput: it crashed from 7449 Mbps (Baseline) down to 1090 Mbps.
The CPU usage isn't low because it's efficient; the CPU usage is low because the network interface choked. Here is why (Thesis Gold):
Normally, the Linux kernel uses software tricks called TSO (TCP Segmentation Offload) and GRO (Generic Receive Offload). Instead of passing thousands of 1500-byte packets up the stack, the kernel secretly bundles them into massive 64 Kilobyte "mega-packets" to save CPU time. This is how the Baseline achieves 7.4 Gbps.
When you attach an XDP program to a virtual cable (veth), Linux is forced to disable GRO. It must hand your XDP program raw, individual 1500-byte packets. Because of this, the virtual cable becomes congested at about ~1 Gbps. Since the network card (virtual ring buffer) is dropping packets at the door, the CPU has less data to process overall, so the SoftIRQ percentage drops!
Thesis Takeaway: XDP_Pass proves that while the eBPF VM execution cost is nearly zero, the mere act of disabling kernel batching (GRO) creates a throughput bottleneck on virtual interfaces.


"The Baseline benchmark demonstrates a completely unprotected system maximizing throughput by heavily utilizing software packet-batching (GRO/TSO). However, it offers zero protection.
The iptables benchmark demonstrates legacy security: it successfully drops the attack with near-zero CPU overhead, but completely starves legitimate traffic, resulting in 0 Mbps Goodput.
The XDP_Full benchmark demonstrates a state-of-the-art mitigation strategy. While it incurs a slight CPU penalty compared to the Baseline (7% vs 6%) due to the cryptographic generation of SYN cookies and millions of whitelist map lookups, it is the only secure scenario that successfully keeps the server online. It dynamically neutralized 164,000 spoofed attack packets while securely passing 5 million legitimate packets, sustaining nearly 3 Gbps of application-layer goodput."


### Comparisons


Find similar papers

