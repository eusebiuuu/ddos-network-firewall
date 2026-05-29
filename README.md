
## An XDP-based Network Firewall Application for Common DDoS Attacks

### Dependencies

- sudo apt install libbpf-dev
- check ebpf setup
- sudo apt install iperf3 sysstat python3-matplotlib python3-pandas
- full setup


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



### Setting up XDP programs on ports

"To measure the baseline overhead of the eBPF Virtual Machine, a minimal XDP program returning XDP_PASS was attached directly via the kernel's ip link utility. The user-space control daemon was intentionally omitted during this specific scenario to prevent user-space polling mechanisms from skewing the CPU softirq measurements."

You have just stumbled into the most infamous, undocumented trap in eBPF networking: The veth XDP_TX Peer Quirk.
The "Aha!" Moment: How Virtual Cables Work
In Linux, a veth pair is literally a tube. When your XDP firewall on veth-victim executes XDP_TX, it bypasses the entire standard Linux network stack and attempts to shove a raw, unformatted memory frame directly into the hardware receive ring (RX ring) of the peer interface (veth-attacker).
Here is the fatal flaw: If veth-attacker does not have an XDP program loaded, its receive ring isn't configured to understand raw XDP frames. It expects normal kernel skb packets. When it sees your raw XDP frame flying out of the tube, it panics and drops it at the driver level before tcpdump can even see it!

This is a notorious architectural quirk in the Linux kernel regarding veth pairs.
When a normal packet travels over a virtual cable, it is wrapped in a heavy memory structure called an skb. But XDP operates on raw, unformatted memory frames.
When your Victim firewall calls XDP_TX, it shoots a raw XDP memory frame directly at the peer interface on the Switch (br-vic).
However, because br-vic does not have an XDP program attached to it, its network driver says: "I don't know what this raw memory frame is. I only accept skbs!" and it silently drops your SYN-ACK in the trash.
To fix this, we must force the Switch's network driver to allocate XDP receive queues. We do this by attaching a completely empty, dummy XDP program (which just returns XDP_PASS) to the switch ports. This tells the Switch, "Hey, expect raw XDP frames and convert them properly."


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

### Failing Goodput on the first request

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






