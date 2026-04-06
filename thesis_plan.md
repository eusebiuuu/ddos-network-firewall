### Phase 1: The "Stateless Shield" (Learning eBPF/XDP Basics)

- Lucrați organizat la implementare pe git cu mesaje de commit detaliate din care să puteți lua informații când vă apucați de scris lucrarea.
- Goal: Build a simple XDP program that drops traffic based on a blacklist or a primitive rate limit.
- Concept: Use the XDP_DROP action at the driver level to discard packets before they consume CPU cycles in the network stack.
- Hands-on Tip: Use frameworks like libbpf-bootstrap or aya-template (for Rust) to handle the boilerplate code for loading programs and managing maps.
- Initial Test: Simulate a UDP flood using hping3 or iperf3 and measure how CPU usage drops when your filter is enabled.
- [SO wiki](https://wiki.osdev.org/Expanded_Main_Page)
- As few sys calls as possible


### Phase 2: The "Stateful Sentinel" (Protocol & Connection Logic)

- Goal: Move from simple drops to protocol-aware mitigation, such as protecting against TCP SYN floods.
- Concept: Implement SYN Cookies directly in XDP. This allows you to verify connections without allocating memory in the kernel for "half-open" connections, increasing absorption rates by up to 40%.
- Implementation: Use eBPF maps (BPF_MAP_TYPE_LRU_HASH) to track packet counts per source IP within a time window.


### Phase 3: The "Intelligent Defender" (Thesis Contribution)

- Meeting with professor for feedback
- Goal: Integrate the "innovation" that sets your thesis apart.
- Concept: This is where you implement the "Machine Learning Fast Path" or "Semantic Detection" found in the literature.
- Implementation: Use a Decoupled Control Path. Your eBPF program (Fast Path) performs real-time inference using integer-only math, while a user-space daemon (Slow Path) handles complex ML training or rule orchestration.
- Literature review
- If you want to impress your professors, look into **SYN Cookies** implemented in XDP. Instead of just "dropping" packets, your firewall can actually respond to the attacker with a cryptographic challenge. If they don't respond correctly, they never reach your server. It's a classic "Hard Core" OS technique.
- Create graphs and statistics
- Case study: AtCoder DDoS problems

**Sources**

- https://docs.google.com/document/d/1dcS734kP9SNQB3BWym8vjwciQTQ6IANR7vHMysSHt1k/edit?tab=t.0
- [https://scholar.google.com](https://scholar.google.com)
- [https://arxiv.org/list/cs.AI/recent](https://arxiv.org/list/cs.AI/recent "https://arxiv.org/list/cs.ai/recent")  
- [https://arxiv.org/list/cs.LG/recent](https://arxiv.org/list/cs.LG/recent "https://arxiv.org/list/cs.lg/recent")  
- [https://arxiv.org/list/cs.CR/recent](https://arxiv.org/list/cs.CR/recent "https://arxiv.org/list/cs.cr/recent")  
- [https://arxiv.org/list/cs.NI/recent](https://arxiv.org/list/cs.NI/recent "https://arxiv.org/list/cs.ni/recent")  
- [https://arxiv.org/list/cs.OS/recent](https://arxiv.org/list/cs.OS/recent "https://arxiv.org/list/cs.os/recent")
- The Art of Exploitation book Erickson




