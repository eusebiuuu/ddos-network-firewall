
## Network Topology

```mermaid
graph TD
    subgraph switch["Switch NS"]
        br0[br0 Linux Bridge]
        br-att[br-att\nXDP_PASS]
        br-cli[br-cli\nXDP_PASS]
        br-vic[br-vic\nXDP_PASS]
        br0 --- br-att & br-cli & br-vic
    end

    subgraph attacker["Attacker NS — 10.0.0.1"]
        hping[hping3 SYN/ICMP/Smurf\n--rand-source --flood]
        veth-att[veth-att\nXDP_PASS]
        hping --> veth-att
    end

    subgraph client["Client NS — 10.0.0.3"]
        iperf-c[iperf3 -c 10.0.0.2\nlegit traffic]
        veth-cli[veth-cli]
        iperf-c --> veth-cli
    end

    subgraph victim["Victim NS — 10.0.0.2"]
        iperf-s[iperf3 -s :5201]
        veth-vic[veth-vic\nprotection loaded here]
        veth-vic --> iperf-s
    end

    veth-att <--> br-att
    veth-cli <--> br-cli
    veth-vic <--> br-vic
```

## Protection Layers — Linux Packet Path

```mermaid
flowchart LR
    NIC[NIC\nDriver] --> XDP

    XDP["XDP hook\neBPF at driver level\nbefore sk_buff alloc\n─────────────\nXDP Firewall:\nSYN cookies\nrate limiting\nblocklist"]

    XDP --> TC

    TC["TC Ingress\nclsact qdisc\nafter sk_buff alloc\n─────────────\ntc flower:\nwhitelist 10.0.0.3\ndrop TCP SYN\ndrop ICMP"]

    TC --> NFT

    NFT["netdev ingress hook\nnftables\n─────────────\nnft table netdev:\nwhitelist 10.0.0.3\ndrop TCP SYN\ndrop ICMP"]

    NFT --> STACK[Kernel\nNetwork Stack\nBaseline:\nno extra rules]

    STACK --> APP["iperf3 :5201\nvictim app"]

    style XDP fill:#2d6a2d,color:#fff
    style TC fill:#2d4a6a,color:#fff
    style NFT fill:#6a2d2d,color:#fff
    style STACK fill:#555,color:#fff
```

## Benchmark Attack Scenarios

```mermaid
graph TD
    subgraph attacks["Attacks — hping3 from 10.0.0.1"]
        A1["SYN Flood\n-S -p 5201 --flood --rand-source"]
        A2["Ping of Death\n--icmp --frag -d 56000 --rand-source"]
        A3["Smurf Attack\n--icmp --spoof 10.0.0.2 10.0.0.255"]
    end

    subgraph defenses["Protection Scenarios (veth-victim)"]
        D0[Baseline\nkernel defaults]
        D1["nftables\nnetdev ingress hook\nflower rules"]
        D2["tc flower\nclsact ingress qdisc"]
        D3["XDP Firewall\neBPF + SYN cookies\n+ per-IP rate limiting"]
    end

    subgraph metrics["Measured Metrics"]
        M1[CPU SoftIRQ %\nmpstat]
        M2[Goodput Mbps\niperf3 from 10.0.0.3]
        M3[Raw RX packets\nip -s link]
    end

    attacks -->|flood victim 10.0.0.2| defenses
    defenses -->|measured by| metrics
```

## Packet Processing Pipeline
```mermaid
flowchart TD
    PKT([Inbound packet\nraw frame at NIC driver])
    PKT --> PARSE[Parse ETH → IPv4]
    PARSE --> BL{In blocklist?\nLRU_HASH 100K}

    BL -->|HIT| D1([XDP_DROP\nstats.DROP++])
    BL -->|MISS| PROTO{Protocol?}

    PROTO -->|ICMP| POD{"MF flag or\noffset≠0?\nPing of Death"}
    POD -->|Yes| D2(["blocklist src_ip\nREASON_PING_OF_DEATH\nXDP_DROP"])
    POD -->|No| SMURF{"ICMP Echo\nto *.255?\nSmurf Attack"}
    SMURF -->|Yes| D3(["blocklist src_ip\nREASON_SMURF_ATTACK\nXDP_DROP"])
    SMURF -->|No| RL

    PROTO -->|UDP| RL

    RL["Rate limit check\nrate_state LRU_HASH 100K\nkey: {src_ip, proto}"]
    RL --> RLENTRY{Entry exists?}
    RLENTRY -->|No| RLINIT["Init: count=1\nwindow_start=now"]
    RLINIT --> PRL([XDP_PASS\nstats.PASS++])
    RLENTRY -->|Yes| RLWIN{"now - window_start\n> 1 second?"}
    RLWIN -->|Yes| RLRESET["Reset: count=1\nwindow_start=now"]
    RLRESET --> PRL2([XDP_PASS\nstats.PASS++])
    RLWIN -->|No| RLCOUNT[count++]
    RLCOUNT --> RLTHRESH{"count > threshold?\nUDP: 10,000/s\nICMP: 100/s"}
    RLTHRESH -->|No| PRL3([XDP_PASS\nstats.PASS++])
    RLTHRESH -->|Yes| D5(["blocklist src_ip\nREASON_UDP/ICMP_FLOOD\nXDP_DROP"])

    PROTO -->|TCP| VER{In verified_ips?}
    VER -->|Yes| P3([XDP_PASS\nstats.PASS++])
    VER -->|No| SYN{SYN only?\nno ACK flag}

    SYN -->|Yes — new connection| COOKIE["Calc Jenkins cookie
    hash(saddr,daddr,sport,dport)
    ── Rewrite packet ──
    swap src↔dst IP + port
    flags = SYN-ACK
    seq = cookie
    ── Recalc checksums ──
    IP header 20B + TCP 24B
    calc_ip_csum_20b()
    calc_tcp_csum_24b()"]
    COOKIE --> TX1([XDP_TX → attacker\nstats.TX++])

    SYN -->|ACK — reply to our SYN-ACK| CKVAL{"cookie valid?\nack_seq - 1 == expected"}
    CKVAL -->|Match| WL["Add to verified_ips\nRewrite RST\nswap IPs + ports"]
    WL --> TX2([XDP_TX\nstats.TX++])
    CKVAL -->|Mismatch| D4([XDP_DROP\nstats.DROP++])

    SYN -->|Other TCP| D6([XDP_DROP\nstats.DROP++])

    PROTO -->|Other| P2([XDP_PASS\nstats.PASS++])
```

## Kernel and Userspace Communication via BPF Maps
```mermaid
graph LR
    subgraph kernel["Kernel Space — xdp_firewall.kern.c  SEC(xdp)"]
        K1[Packet processing\nPASS / DROP / TX logic]
        K2[SYN cookie engine\nJenkins hash]
        K3[ICMP detector\nPoD + Smurf]
    end

    subgraph maps["BPF Maps"]
        M1["stats\nPERCPU_ARRAY 3\nPASS · DROP · TX"]
        M2["blocklist\nLRU_HASH 100K\nkey: src_ip → reason\npinned: /run/bpf/..."]
        M3["verified_ips\nLRU_HASH 100K\nkey: src_ip → timestamp"]
        M4["rate_state\nLRU_HASH 100K\nkey: {src_ip, proto}\nval: {count, window_start_ns}\nUDP: 10,000/s · ICMP: 100/s\nwindow: 1s"]
    end

    subgraph userspace["Userspace — xdp_firewall.user.c"]
        U1[Load BPF skeleton\nattach to interface]
        U2[Poll stats every 2s\nsum across CPUs\nprint PASS/DROP/TX]
        U3["--unblock IP\nbpf_map_delete_elem"]
    end

    subgraph fs["Filesystem"]
        F1["/run/bpf/xdp_firewall_blocklist"]
    end

    K1 -->|write| M1
    K1 -->|read/write| M2
    K1 -->|read/write| M3
    M1 -->|read| U2
    M2 -->|read| U2
    U3 -->|delete| M2
    M2 <-->|pin/open| F1
    U1 -->|bpf_prog_load\nXDP attach| kernel
```

## Build Pipeline
```mermaid
flowchart LR
    subgraph firewall["Firewall"]
        KC[xdp_firewall.kern.c]
        KO[xdp_firewall.kern.o]
        SK[xdp_firewall.skel.h]
        UC[xdp_firewall.user.c]
        BIN([xdp_firewall\nbinary])

        KC -->|clang -target bpf -O2| KO
        KO -->|bpftool gen skeleton| SK
        SK --> BIN
        UC --> BIN
    end

    subgraph pass["Pass dummy"]
        PC[xdp_pass.kern.c]
        PO[xdp_pass.kern.o]
        PS[xdp_pass.skel.h]
        PBIN([xdp_pass\nbinary])

        PC -->|clang -target bpf -O2| PO
        PO -->|bpftool gen skeleton| PS
        PS --> PBIN
    end

    LIB[libbpf\nlib/libbpf/src] --> BIN & PBIN
    BIN -->|clang link| BIN
```