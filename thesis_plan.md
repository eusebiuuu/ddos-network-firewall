### Gathering Results

- Fix the metrics: packets dropped / consumed by each scenario & cpu usage and goodput & run multiple times and automate taking the average & plotting python program
- improve iptables: Use iptables to drop the traffic and measure the CPU again. It will still be high because sk_buffs are still being created.
- Add amplifier metrics
- Better metrics: compare 1Mb, to 100Mb, to 1Gb
- Build scenarios
- Are some broadcast requests sent to the amplifier good?
- Understand the networking linux commands - what protocols each command does & more
- Create graphs and statistics
- is the code thread-safe?

### Polishing

- Improve the design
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


