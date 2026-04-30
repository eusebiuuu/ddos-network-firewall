### Phase 1: The "Stateless Shield" (Learning eBPF/XDP Basics)

- https://github.com/eunomia-bpf/bpf-developer-tutorial
- Goal: Build a simple XDP program that drops traffic based on a blacklist or a primitive rate limit. Call it from user space
- Concept: Use the XDP_DROP action at the driver level to discard packets before they consume CPU cycles in the network stack.
- Hands-on Tip: Use frameworks like libbpf-bootstrap to handle the boilerplate code for loading programs and managing maps.
- Have race conditions in mind
- Measuring the "Why" (DDoS & Performance)
- Initial Test: Simulate a UDP flood using hping3 or iperf3 and measure how CPU usage drops when your filter is enabled.
- Run a UDP flood and use top or htop to show the CPU struggling to process interrupts (si or System IRQ).
- Use iptables to drop the traffic and measure the CPU again. It will still be high because sk_buffs are still being created.
- Enable your program. You should see a dramatic decrease in CPU usage because the packets are discarded before the kernel even allocates memory for them.
- Find other metrics
- As few sys calls as possible


### Phase 2: The "Stateful Sentinel" (Protocol & Connection Logic)

- Beej's Guide to Network Programming
- https://linux-kernel-labs.github.io/refs/heads/master/labs/networking.html
- Read again "The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel."
- What about these?
  - communication between process and their sockets
  - client-server & P2P
  - TCP
  - UDP
  - TLS
  - ICMP
  - Intrusion detection system
  - Middleboxes
  - Snort
  - IDS / IPS
  - Firewall
  - https://0xshakhawat.medium.com/networking-protocols-explained-cybersecurity-4575e40403e7
  - Check code snippets for UDP and TCP network application
  - FSM in program designs
  - UDP congestions - RFC 4340
  - https://github.com/qmonnet/awesome-ebpf?tab=readme-ov-file#projects-related-to-ebpf
  - Check the book for more protocols to integrate
- Brendan Gregg’s Blog: He is the guru of Linux performance. Look for his articles on BPF Performance Tools.
- Cloudflare’s Blog: Cloudflare uses XDP to mitigate some of the world's largest DDoS attacks. Search their blog for "L4Drop" or "XDP DDoS" to see real-world applications of your project.
- Read books about DDoS & note practices
- Defend against most types of DDoS attacks
- Goal: Move from simple drops to protocol-aware mitigation, such as protecting against TCP SYN floods.
- Drop packets if load increases & generalisation
- Concept: Implement SYN Cookies directly in XDP. This allows you to verify connections without allocating memory in the kernel for "half-open" connections, increasing absorption rates by up to 40%.
- Implementation: Use eBPF maps (BPF_MAP_TYPE_LRU_HASH) to track packet counts per source IP within a time window.
- [SO wiki](https://wiki.osdev.org/Expanded_Main_Page)
- Run a UDP flood and use top or htop to show the CPU struggling to process interrupts (si or System IRQ).
- Use iptables to drop the traffic and measure the CPU again. It will still be high because sk_buffs are still being created.
- Enable your program. You should see a dramatic decrease in CPU usage because the packets are discarded before the kernel even allocates memory for them.


### Phase 3: The "Intelligent Defender" (Thesis Contribution)

- Document why did you changed the theme
- Cerinte licenta mihail
- Ad blocker packet filter
- Meeting with professor for feedback & announce thesis topic change
- Goal: Integrate the "innovation" that sets your thesis apart.
- Concept: This is where you implement the "Machine Learning Fast Path" or "Semantic Detection" found in the literature.
- Implementation: Use a Decoupled Control Path. Your eBPF program (Fast Path) performs real-time inference using integer-only math, while a user-space daemon (Slow Path) handles complex ML training or rule orchestration.
- The Art of Exploitation book Erickson
- Literature review
- If you want to impress your professors, look into **SYN Cookies** implemented in XDP. Instead of just "dropping" packets, your firewall can actually respond to the attacker with a cryptographic challenge. If they don't respond correctly, they never reach your server. It's a classic "Hard Core" OS technique.
- Create graphs and statistics
- Case study: AtCoder DDoS problems
- How to Stand Out from Existing Work
- Run a UDP flood and use top or htop to show the CPU struggling to process interrupts (si or System IRQ).
- Use iptables to drop the traffic and measure the CPU again. It will still be high because sk_buffs are still being created.
- Enable your program. You should see a dramatic decrease in CPU usage because the packets are discarded before the kernel even allocates memory for them.

- Implement a load balancer

Since most eBPF firewalls focus on simple rate-limiting, you can achieve originality by targeting specific "blind spots" in the current literature:

    Mitigating "Carpet Bombing" Attacks: Most firewalls protect a single IP. Carpet bombing targets an entire subnet with low-volume traffic per IP to evade detection. Building a system that aggregates features across a network to detect these distributed spikes would be a significant contribution.

    Semantic DDoS Detection: Instead of looking at packet rates, monitor system call timing. For example, the CODAX framework tracks the CPU time between accept() and close() calls to identify malicious connections that stay open just to drain resources.

    IoT-Specific Behavioral Enforcement: Build a firewall that enforces Manufacturer Usage Description (MUD) profiles. This ensures an IoT device (like a smart camera) can only talk to its intended server, automatically dropping any other traffic.

    Protocol-Aware Defense (L7/L4 Hybrid): Focus on vulnerabilities in specific protocols like NTP or DNS. Traditional firewalls struggle with these because they require deep packet inspection (DPI) to distinguish between legitimate queries and amplification responses.

**Essential Research Papers for Your Analysis**

Here is a list of high-impact papers from 2020–2025 to research for your thesis:

    CODAX (2024): Container-aware DDoS Attack detection using eXtended Berkeley Packet Filter. Focuses on CPU-time-based detection in container environments.

    NetRadar (2026): Enabling Robust Carpet Bombing DDoS Detection. Provides a server-gateway cooperation architecture to stop subnet-wide floods.

    LiteFlow (2022/2024): A Hybrid Solution to Build High-Performance Adaptive Neural Networks for Kernel Datapath. The standard for decoupling ML inference from tuning.

    Tolay (2025): eBPF-Based Real-Time DDoS Mitigation for IoT Edge Devices. Validates mitigation on Raspberry Pi 4 with 97% effectiveness.

    X-IDS and R-XIDS (2025): An eBPF-based solution for security attacks in IoT environments. Compares volumetric defense (X-IDS) with stealthy routing anomaly detection (R-XIDS).

    Penkov et al. (2020): Issuing SYN Cookies in XDP. The foundational paper for high-performance TCP handshake protection.

    Bachl et al. (2021/2022): A flow-based IDS using Machine Learning in eBPF. Demonstrates a decision tree implementation entirely in kernel space.

- Contribute to xdp-tutorial
- Participate in CTF competitions

**Sources**

- https://docs.google.com/document/d/1dcS734kP9SNQB3BWym8vjwciQTQ6IANR7vHMysSHt1k/edit?tab=t.0
- [https://scholar.google.com](https://scholar.google.com)
- [https://arxiv.org/list/cs.AI/recent](https://arxiv.org/list/cs.AI/recent "https://arxiv.org/list/cs.ai/recent")  
- [https://arxiv.org/list/cs.LG/recent](https://arxiv.org/list/cs.LG/recent "https://arxiv.org/list/cs.lg/recent")  
- [https://arxiv.org/list/cs.CR/recent](https://arxiv.org/list/cs.CR/recent "https://arxiv.org/list/cs.cr/recent")  
- [https://arxiv.org/list/cs.NI/recent](https://arxiv.org/list/cs.NI/recent "https://arxiv.org/list/cs.ni/recent")  
- [https://arxiv.org/list/cs.OS/recent](https://arxiv.org/list/cs.OS/recent "https://arxiv.org/list/cs.os/recent")




