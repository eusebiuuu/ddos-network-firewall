
### Improvements


Mitigating "Carpet Bombing" Attacks: Most firewalls protect a single IP. Carpet bombing targets an entire subnet with low-volume traffic per IP to evade detection. Building a system that aggregates features across a network to detect these distributed spikes would be a significant contribution. (NetRadar (2026): Enabling Robust Carpet Bombing DDoS Detection. Provides a server-gateway cooperation architecture to stop subnet-wide floods.)

Protocol-Aware Defense (L7/L4 Hybrid): Focus on vulnerabilities in specific protocols like NTP or DNS. Traditional firewalls struggle with these because they require deep packet inspection (DPI) to distinguish between legitimate queries and amplification responses.

CODAX for semantic detection: CODAX (2024): Container-aware DDoS Attack detection using eXtended Berkeley Packet Filter. Focuses on CPU-time-based detection in container environments.

- is the code thread-safe?
- Read books about DDoS & note practices
- Defend against all types of DDoS attacks
- Metrics for defending each type of DDoS implemented (vs no protection vs std protection)
- CODAX (2024): Container-aware DDoS Attack detection using eXtended Berkeley Packet Filter. Focuses on CPU-time-based detection in container environments.
- [https://scholar.google.com](https://scholar.google.com)
- [https://arxiv.org/list/cs.CR/recent](https://arxiv.org/list/cs.CR/recent "https://arxiv.org/list/cs.cr/recent")  
- [https://arxiv.org/list/cs.NI/recent](https://arxiv.org/list/cs.NI/recent "https://arxiv.org/list/cs.ni/recent")  
- [https://arxiv.org/list/cs.OS/recent](https://arxiv.org/list/cs.OS/recent "https://arxiv.org/list/cs.os/recent")


### Advice

- improve iptables: Use iptables to drop the traffic and measure the CPU again. It will still be high because sk_buffs are still being created.
- Fix the metrics
- Improve the design
- Create graphs and statistics
- Find papers with similar goals
- Clean the code and note important details
- Document why did you changed the theme
- Meeting with professor for feedback & announce thesis topic change & print paper to sign & english thesis


### Polishing

- Create graphs and statistics
- Multiple network namespaces and simulations
- IPv4 and IPv6 support
- Configure constants
- Clean the code and note important details
- Add `--help`, error handling, logging to daemon
- Write README with build + run instructions
- Feed benchmark output directly into the thesis Results chapter


### Extra

- Beej's Guide to Network Programming
- The Art of Exploitation book Erickson
- Ad blocker packet filter
- Contribute to xdp-tutorial
- Participate in CTF competitions
- https://github.com/qmonnet/awesome-ebpf?tab=readme-ov-file#projects-related-to-ebpf


