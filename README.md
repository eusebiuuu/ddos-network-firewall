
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

### Linux Commands

- Understand the networking linux commands - what protocols each command does & more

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

### Software Networks vs Hardware Networks

The Autopsy: The veth Trap

When you use a real hardware Network Interface Card (NIC), it receives electrical signals and uses hardware queues to trigger a SoftIRQ on whichever CPU core you specify.

A veth pair does not have hardware queues. It is purely a software construct. In the Linux kernel, to maximize cache locality and speed, the veth driver forces the receiver's SoftIRQ to process on the exact same CPU core that the sender used to transmit the packet.

Because you pinned your attacker (hping3) to Core 0, the Linux kernel forced the Victim's incoming packet processing to also happen on Core 0.
Why RPS (Receive Packet Steering) Failed

You correctly applied RPS to push traffic to Core 1, but it didn't work for two reasons:

    XDP Architecture: XDP executes at the lowest possible level of the driver stack. It intercepts the packet the microsecond it touches the veth interface on Core 0. If XDP drops the packet, it dies on Core 0. RPS operates higher up in the network stack, meaning RPS never even gets a chance to see the XDP-dropped packets.

    Baseline Saturation: Even without XDP, the initial NAPI polling (the kernel reading the packets off the virtual wire) must happen on Core 0 before RPS can move them to Core 1. Under a massive flood, Core 0 gets completely overwhelmed just pulling the packets off the wire, trapping the SoftIRQ on Core 0.

Look at your Baseline and iptables results. Why are they taking less CPU (33-37%) when they ingest more packets? Because the Linux networking stack is cheating.

When the Baseline kernel tries to reply to 3.5 million SYNs, the outgoing SYN-ACK packets go into a buffer called the Queueing Discipline (qdisc). Under a massive DDoS, this qdisc fills up in a matter of milliseconds. Once it's full, the kernel silently drops the outgoing SYN-ACKs inside the buffer. It doesn't actually transmit them, so it saves massive amounts of CPU.

Your XDP program does not use the qdisc.
XDP_TX completely bypasses the kernel's queueing disciplines and violently forces the network card driver to transmit the packet.

You permitted 10,000 SYNs per second. Over the duration of your test, your firewall mathematically generated and successfully forced the virtual cable to transmit 200,004 SYN Cookies. Pushing 200,000 raw packets across the wire via XDP_TX is what is generating your 40.80% SoftIRQ.

It is absolutely not the SYN cookie math keeping the CPU at 28%. Because of the rate limiter you just implemented, your firewall only performed the math 20,004 times out of 8.1 million packets.

The 28% CPU usage is the "Virtual Wire Penalty".
Because you are using veth (Virtual Ethernet) cables instead of physical Network Interface Cards (NICs), there is no hardware chip to process the incoming electrical signals. Instead, the Linux kernel has to use CPU cycles just to pull the raw memory buffers off the virtual wire via a mechanism called NAPI (New API) polling.

XDP is intercepting and dropping the packets the millisecond they leave the NAPI poll, but the CPU still has to do the polling.
If you were running this exact same XDP code on a physical bare-metal server with a native eBPF-compatible NIC (like a Mellanox or Intel card), the NIC driver would drop the packet in hardware before the CPU even wakes up. On bare metal, your CPU usage would be < 2%. In a virtual namespace, 28% is the absolute physical floor for processing 8.1 million packets.

### NAPI Threads

You have just hit the hard boundary between physical hardware and virtualized software.

While Threaded NAPI is a standard, supported feature for physical bare-metal Network Interface Cards (NICs like Intel, Broadcom, or Mellanox), the veth (Virtual Ethernet) driver in many Linux kernels explicitly rejects the threaded flag.

Because a veth cable is purely a software construct with no physical hardware interrupts to manage, the kernel driver throws an EOPNOTSUPP (Operation not supported) error when you try to force it into a threaded polling mode. It insists on handling the NAPI polling via the standard SoftIRQ on the same core the sender used (Core 0).

bash: line 1: echo: write error: Operation not supported


### Why 28% is minimum possible

The Reality of Virtual Network Interfaces (veth)

If you were on a physical, bare-metal server with a high-end SmartNIC (like a Mellanox card) that supported Native or Offloaded XDP, the network card's onboard hardware chip would look at the packet, see your XDP program, and vaporize it directly on the silicon. The packet would never touch the operating system, and your CPU usage would literally be 0%.

But you are using a veth (Virtual Ethernet) interface inside a Linux namespace. A veth interface has no hardware chip. It is 100% software.

When your 4 parallel hping3 instances fire millions of packets down that virtual cable, the Linux kernel must perform the following actions per packet on Core 0 before your XDP program even runs:

    Context Switch / Inter-Process Communication: The packet must be moved from the memory space of the Attacker namespace into the memory space of the Victim namespace.

    NAPI Allocation: The kernel's driver framework (NAPI) must allocate a lightweight chunk of memory (a pointer page) to hold the incoming raw frame.

    Interrupt Handling: The kernel triggers a SoftIRQ to alert the system that new bytes have just arrived on the virtual wire and need to be read.

Your XDP_DROP program executes right after Step 3. It intercepts the pointer, says return XDP_DROP;, and prevents Steps 4 through 10 (allocating a massive sk_buff structure, parsing Layer 3/4 headers, running iptables, running routing tables, etc.).

That 28% SoftIRQ is the raw, un-bypassable CPU cost of Steps 1, 2, and 3.
Think of it like a physical mailroom:

    Traditional Linux Network Stack (Baseline): A mail carrier drops off millions of letters. Your receptionist opens every letter, reads it, writes it into a state logbook, verifies the address, and then throws it in the trash. (Takes massive memory and CPU).

    XDP Firewall / XDP Drop: The mail carrier drops off millions of letters. Your receptionist stands at the door, glances at the envelope, and instantly throws it into a recycling bin without opening it. (Takes much less CPU).

    The 28% Bottleneck: Even though the receptionist is throwing the letters away instantly without opening them, the mail carrier still has to physically carry the heavy bags of mail up the stairs and dump them on the floor. The physical act of dumping the letters into the room is what is taking up 28% of Core 0's energy.

### ARP Drought

Before hping3 can blast millions of IP packets down a virtual cable, the Attacker's Linux kernel has to ask a fundamental question: "What is the physical MAC address of the Victim's IP?"

To find out, the Attacker broadcasts an ARP Request (ARP, Request who-has 10.0.0.2).

    The ARP request travels down the cable and hits veth-victim.

    Your pure XDP_DROP program instantly intercepts it and deletes it.

    The Victim's actual operating system never sees the ARP request, so it never sends an ARP Reply.

    Because the Attacker's kernel can never resolve the MAC address, hping3 refuses to send a single packet. It just sits there, completely blind, unable to form a layer-2 frame.

The exact same thing happened to your iperf3 client. The 3 packets you caught in your metrics engine were just the initial blind ARP discovery attempts before both namespaces completely gave up. The attack never even started, which is why your CPU is at 0.00%.


### XDP Rate Limiter

If a firewall uses a Global Rate Limiter to protect CPU usage, an attacker simply has to send enough volume to keep the rate limit permanently maxed out. This turns the firewall into a weapon against its own network, locking out legitimate users.

To achieve 100% deterministic, flawless Goodput under a massive volumetric flood, an XDP firewall must abandon the global rate limiter and rely entirely on the stateless cryptography of the SYN cookie—trading CPU cycles (XDP_TX) for guaranteed availability.

### No dropping packets shown for performance reasons

### Line that changes everything

- why did the baseline and iptables had perfect goodput
`ip netns exec victim ip route add default via $ATTACKER_IP > /dev/null 2>&1`

### 8Mb vs 10Mb

To prove this definitively, we can swap the client and victim's TCP algorithm from CUBIC to BBR (Bottleneck Bandwidth and Round-trip propagation time).

Unlike CUBIC, BBR does not care about latency or micro-delays. It only slows down if it physically detects missing packets. Because your diagnostics prove there are zero packet drops in the XDP path, BBR will aggressively ignore the CPU jitter and push a flawless 10 Mbps every single time.

The CUBIC Way (Before): The client sends a packet. The CPU is busy generating XDP SYN cookies, so the packet sits in a buffer for 2 milliseconds. CUBIC sees the RTT spike, assumes a router somewhere is dropping packets, and panics, dropping your speed to 8 Mbps.

The BBR Way (Now): The client sends a packet. The CPU is busy, and the packet is delayed by 2 milliseconds. BBR receives the eventual acknowledgment, looks at the math, and says: "The packet was delayed, but it was NOT dropped. The pipe is still physically wide enough." BBR refuses to throttle the transmission window and aggressively shoves the next packets through at the full 10 Mbps rate.

### Raw Packets on XDP

- sent cookies
- one way for baseline and iptables vs two ways for xdp

### Comparisons


Find similar papers

### Possible Questions (bioinfo)

