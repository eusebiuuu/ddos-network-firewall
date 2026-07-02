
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

