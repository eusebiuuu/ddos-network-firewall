
## An XDP-based Network Firewall Application for Common DDoS Attacks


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

- ICMP flood attacks
- SYN flood attacks
- UDP flood attacks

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
- CODAX (2024): Container-aware DDoS Attack detection using eXtended Berkeley Packet Filter. Focuses on CPU-time-based detection in container environments.
- Check professor research: https://cs.unibuc.ro/~pirofti/deddos.html
- Read books about DDoS & note practices
- (NetRadar (2026): Enabling Robust Carpet Bombing DDoS Detection. Provides a server-gateway cooperation architecture to stop subnet-wide floods.)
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


### Setting up XDP programs on ports

This is a notorious architectural quirk in the Linux kernel regarding veth pairs.
When a normal packet travels over a virtual cable, it is wrapped in a heavy memory structure called an skb. But XDP operates on raw, unformatted memory frames.
When your Victim firewall calls XDP_TX, it shoots a raw XDP memory frame directly at the peer interface on the Switch (br-vic).
However, because br-vic does not have an XDP program attached to it, its network driver says: "I don't know what this raw memory frame is. I only accept skbs!" and it silently drops your SYN-ACK in the trash.
To fix this, we must force the Switch's network driver to allocate XDP receive queues. We do this by attaching a completely empty, dummy XDP program (which just returns XDP_PASS) to the switch ports. This tells the Switch, "Hey, expect raw XDP frames and convert them properly."

### Artificial capping

n the 1990s, a flood of packets would trigger a hardware interrupt for every single packet. A ping flood would instantly lock the CPU at 100% (an "Interrupt Storm"), crashing the server.

To fix this, Linux introduced NAPI (New API). Under NAPI, when traffic is high, the network card driver disables hardware interrupts and switches to "Polling Mode."
The kernel wakes up a SoftIRQ thread (which is what your mpstat is measuring), looks at the network card, and says: "I will process a maximum of 64 packets (the NAPI budget), and then I am going back to sleep so user-space applications can run."

Your CPU is at 7.64% because the kernel is artificially capping it. It refuses to spend more time processing network packets, protecting the rest of the operating system.

2. The Ring Buffer (The Invisible Clog)

Between your network card (the veth driver) and the Linux IP stack is a fixed-size queue in memory called the RX Ring Buffer.

During the Baseline_Smurf attack:

    hping3 blasts millions of packets per second at the Victim.

    The packets fly into the Victim's RX Ring Buffer.

    The CPU wakes up (SoftIRQ), processes its budget of 64 packets, and goes back to sleep.

    Because packets are arriving 10,000x faster than the CPU is reading them, the Ring Buffer completely fills up in milliseconds.

3. The "Tail Drop" (Why drops don't use CPU)

What happens when a packet arrives at a Ring Buffer that is already 100% full?
The network card driver performs a Tail Drop. It simply overwrites the memory address or discards the frame instantly.

    Allocating an sk_buff (what the kernel does to read a packet) costs thousands of CPU cycles.

    Tail Dropping a packet costs zero CPU cycles. It is just a dropped pointer in hardware/driver memory.

Because the interface is tail-dropping millions of packets silently, the CPU doesn't have to process them. This is why the CPU stays low.


### Checksum problems

The "Blank Check" Checksum Paradox

To explain why your bpf_csum_diff corrupted the packet, we have to look at how Linux optimizes virtual networks.

Calculating a TCP checksum requires adding up every single byte in the packet. Doing this in software is computationally expensive. Therefore, modern operating systems use Hardware Offloading—they leave the checksum field blank (0x0000), send the packet to the physical Network Interface Card (NIC), and the NIC's silicon chip calculates and fills in the checksum at lightning speed just before the packet hits the physical copper wire.

But veth cables don't have physical silicon chips; they are just memory tunnels in the kernel.
To save CPU, the Linux kernel relies on a feature called CHECKSUM_PARTIAL. When the Client sends a packet through a veth tunnel, the kernel leaves the checksum field blank (0x0000) and attaches a hidden tag that says: "Trust me, I generated this locally. Assume the checksum is correct and don't bother calculating it."

The XDP Collision:
XDP executes at the lowest possible driver level, intercepting the raw memory of the packet.

    Your XDP program receives the Client's SYN packet. The packet's TCP checksum field is 0x0000.

    To save CPU, your code doesn't calculate a new checksum from scratch. It uses bpf_csum_diff. This function calculates the mathematical difference between a SYN and a SYN-ACK, and adds that difference to the existing checksum.

    The math looks like this: 0x0000 (Existing) + 0x0112 (The SYN-ACK Diff) = 0x0112.

    Your XDP program bounces the packet back to the Client with a checksum of 0x0112.

    The Client receives the packet. Because it's an incoming packet, the Client's kernel strictly validates it. It adds up all the bytes, realizes the true checksum should be something like 0xA4B2, compares it to your 0x0112, declares the packet corrupted, and drops it.

### Failing Goodput

The trace_pipe proves that during your manual run, the Client's IP (10.0.0.4) was already inside the BPF map before iperf3 even sent its first data packet.
How did it get there? When you run scripts manually, the BPF map state persists in memory. A previous failed attempt triggered your code to add the IP to the map. When you ran iperf3 again, XDP saw the IP in the map, returned XDP_PASS, and bypassed the SYN cookie logic. Once again, the Linux kernel handled the actual SYN and successfully established the connection.
The Sterile Benchmark Reality

This completely explains why the automated run_benchmarks.sh fails with 0.00 Mbps.

    The script wipes the environment clean and clears the BPF map.

    The Client sends a SYN.

    Because the map is empty, your XDP code intercepts the SYN and bounces the SYN-ACK.

    The Client sends the final ACK. XDP validates it, adds the IP to the map, and passes the ACK to the kernel.

    The kernel receives an ACK without ever seeing a SYN, panics, and fires a TCP RST.

    iperf3 immediately dies and logs a fatal error.

    The Goodput locks in at 0.00 Mbps.

Your XDP program successfully survived the DDoS and successfully verified the legitimate Client—but the act of verifying it killed the application's first attempt to connect.
The Enterprise Crossroads

Because you cannot create a kernel socket from raw XDP, a pure, stateless XDP firewall inherently acts as a "sacrificial gate." The first connection attempt fails to establish, but whitelists the IP so that the second attempt succeeds.

### The 3-Core Pinned Architecture



### Comparisons


Find similar papers

