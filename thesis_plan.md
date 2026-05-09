
### Refinements

- Fix the metrics
- Use iptables to drop the traffic and measure the CPU again. It will still be high because sk_buffs are still being created.
- Improve the design
- improve iptables
- is the code thread-safe?
- Multiple network namespaces and simulations

### Improvements

- Summarize the existent features
- How to Stand Out from Existing Work

- Concept: This is where you implement the "Machine Learning Fast Path" or "Semantic Detection" found in the literature.
- Implementation: Use a Decoupled Control Path. Your eBPF program (Fast Path) performs real-time inference using integer-only math, while a user-space daemon (Slow Path) handles complex ML training or rule orchestration.

Mitigating "Carpet Bombing" Attacks: Most firewalls protect a single IP. Carpet bombing targets an entire subnet with low-volume traffic per IP to evade detection. Building a system that aggregates features across a network to detect these distributed spikes would be a significant contribution.

    Semantic DDoS Detection: Instead of looking at packet rates, monitor system call timing. For example, the CODAX framework tracks the CPU time between accept() and close() calls to identify malicious connections that stay open just to drain resources.

    IoT-Specific Behavioral Enforcement: Build a firewall that enforces Manufacturer Usage Description (MUD) profiles. This ensures an IoT device (like a smart camera) can only talk to its intended server, automatically dropping any other traffic.

    Protocol-Aware Defense (L7/L4 Hybrid): Focus on vulnerabilities in specific protocols like NTP or DNS. Traditional firewalls struggle with these because they require deep packet inspection (DPI) to distinguish between legitimate queries and amplification responses.

- Case study: AtCoder DDoS problems
- https://github.com/qmonnet/awesome-ebpf?tab=readme-ov-file#projects-related-to-ebpf
- Brendan Gregg’s Blog: He is the guru of Linux performance. Look for his articles on BPF Performance Tools.
- Cloudflare’s Blog: Cloudflare uses XDP to mitigate some of the world's largest DDoS attacks. Search their blog for "L4Drop" or "XDP DDoS" to see real-world applications of your project.
- Read books about DDoS & note practices
- Defend against all types of DDoS attacks
- Cerinte licenta mihail
- Find other metrics
- Create graphs and statistics
- Ad blocker packet filter
- The Art of Exploitation book Erickson
- Drop packets if load increases & generalisation
- https://linux-kernel-labs.github.io/refs/heads/master/labs/networking.html
- Beej's Guide to Network Programming
- Penkov et al. (2020) — "Issuing SYN Cookies in XDP" — primary reference for Phase 3
- Hoiland-Jorgensen et al. (2018) — "The eXpress Data Path" — foundational XDP paper
- Cloudflare L4Drop blog post — real-world validation of the same approach
- LiteFlow (2022) — motivates the decoupled control/fast-path split
- Check the book for more protocols to integrate
- CODAX (2024): Container-aware DDoS Attack detection using eXtended Berkeley Packet Filter. Focuses on CPU-time-based detection in container environments.
- NetRadar (2026): Enabling Robust Carpet Bombing DDoS Detection. Provides a server-gateway cooperation architecture to stop subnet-wide floods.
- LiteFlow (2022/2024): A Hybrid Solution to Build High-Performance Adaptive Neural Networks for Kernel Datapath. The standard for decoupling ML inference from tuning.
- Tolay (2025): eBPF-Based Real-Time DDoS Mitigation for IoT Edge Devices. Validates mitigation on Raspberry Pi 4 with 97% effectiveness.
- X-IDS and R-XIDS (2025): An eBPF-based solution for security attacks in IoT environments. Compares volumetric defense (X-IDS) with stealthy routing anomaly detection (R-XIDS).
- Penkov et al. (2020): Issuing SYN Cookies in XDP. The foundational paper for high-performance TCP handshake protection.
- Bachl et al. (2021/2022): A flow-based IDS using Machine Learning in eBPF. Demonstrates a decision tree implementation entirely in kernel space.
- https://docs.google.com/document/d/1dcS734kP9SNQB3BWym8vjwciQTQ6IANR7vHMysSHt1k/edit?tab=t.0
- [https://scholar.google.com](https://scholar.google.com)
- [https://arxiv.org/list/cs.AI/recent](https://arxiv.org/list/cs.AI/recent "https://arxiv.org/list/cs.ai/recent")  
- [https://arxiv.org/list/cs.LG/recent](https://arxiv.org/list/cs.LG/recent "https://arxiv.org/list/cs.lg/recent")  
- [https://arxiv.org/list/cs.CR/recent](https://arxiv.org/list/cs.CR/recent "https://arxiv.org/list/cs.cr/recent")  
- [https://arxiv.org/list/cs.NI/recent](https://arxiv.org/list/cs.NI/recent "https://arxiv.org/list/cs.ni/recent")  
- [https://arxiv.org/list/cs.OS/recent](https://arxiv.org/list/cs.OS/recent "https://arxiv.org/list/cs.os/recent")


### Advice

- Create graphs and statistics
- Find papers with similar goals
- Clean the code and note important details
- Document why did you changed the theme
- Meeting with professor for feedback & announce thesis topic change & print paper to sign & english thesis


### Polishing

- IPv4 and IPv6 support
- Configure constants
- Clean the code and note important details
- Add `--help`, error handling, logging to daemon
- Write README with build + run instructions
- Feed benchmark output directly into the thesis Results chapter


### Extra

- Contribute to xdp-tutorial
- Participate in CTF competitions


