#include "../vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "common.h"

#define ETH_P_IP 0x0800
#define IPPROTO_ICMP 1
#define IPPROTO_UDP 17

#define TCP_FIN  0x01
#define TCP_SYN  0x02
#define TCP_RST  0x04
#define TCP_ACK  0x10

// #define MAX_GLOBAL_SYNS_PER_SEC 10000
// #define ONE_SECOND_NS 1000000000ULL

static const __u32 COOKIE_SECRET = 0xDEADBEEF;

// struct rl_state {
//     __u64 last_time; // Timestamp in nanoseconds
//     __u32 count;     // Number of SYNs seen in the current window
// };

// Global Array Map (Only 1 element needed)
// struct {
//     __uint(type, BPF_MAP_TYPE_ARRAY);
//     __type(key, __u32);
//     __type(value, struct rl_state);
//     __uint(max_entries, 1); 
// } global_syn_limit_map SEC(".maps");


// Stats Map
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, MAX_ACTIONS);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

// Blocklist Map (LRU to prevent exceeding memory from IP spoofing)
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 100000);
    __type(key, __u32);
    __type(value, __u8);
} blocklist SEC(".maps");

// Rate State Map
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 100000);
    __type(key, struct rate_key);
    __type(value, struct rate_val);
} rate_state SEC(".maps");

// Verified IPs Map for SYN Whitelisting
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 100000);
    __type(key, __u32);
    __type(value, __u64); // Store the timestamp as value
} verified_ips SEC(".maps");

static __always_inline void record_action(__u32 action) {
    __u64 *value = bpf_map_lookup_elem(&stats, &action);
    if (value) *value += 1;
}

// Verifier-safe inline Hash (Jenkins One-at-a-Time)
static __always_inline __u32 calc_syncookie(__u32 saddr, __u32 daddr, __u16 sport, __u16 dport) {
    __u32 hash = COOKIE_SECRET;
    hash += saddr; hash += (hash << 10); hash ^= (hash >> 6);
    hash += daddr; hash += (hash << 10); hash ^= (hash >> 6);
    hash += (sport << 16) | dport; hash += (hash << 10); hash ^= (hash >> 6);
    hash += (hash << 3); hash ^= (hash >> 11); hash += (hash << 15);
    return hash;
}

// Swap MAC addresses
static __always_inline void swap_mac(struct ethhdr *eth) {
    __u8 tmp[6];
    __builtin_memcpy(tmp, eth->h_source, 6);
    __builtin_memcpy(eth->h_source, eth->h_dest, 6);
    __builtin_memcpy(eth->h_dest, tmp, 6);
}

// Helper to fold the 32-bit bpf_csum_diff result back into a 16-bit checksum
static __always_inline __u16 csum_fold_helper(__wsum csum) {
    csum = (csum & 0xffff) + (csum >> 16);
    csum = (csum & 0xffff) + (csum >> 16);
    return (__u16)~csum;
}

// Pure, loopless IPv4 checksum for exactly 20 bytes (10 words)
static __always_inline __u16 calc_ip_csum_20b(struct iphdr *ip, void *data_end) {
    // STRICT BOUNDARY: Prove to the verifier the 20 bytes exist
    if ((void *)(ip + 1) > data_end) return 0; 
    
    __u32 sum = 0;
    __u16 *ptr = (__u16 *)ip;
    
    // Explicitly sum exactly 10 words. The verifier loves this.
    sum += ptr[0]; sum += ptr[1]; sum += ptr[2]; sum += ptr[3]; sum += ptr[4];
    sum += ptr[5]; sum += ptr[6]; sum += ptr[7]; sum += ptr[8]; sum += ptr[9];
    
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    return (__u16)~sum;
}

// Pure, loopless TCP checksum for exactly 24 bytes (12 words)
static __always_inline __u16 calc_tcp_csum_24b(struct iphdr *ip, struct tcphdr *tcp, void *data_end) {
    // STRICT BOUNDARY: Prove to the verifier the headers AND options exist
    if ((void *)tcp + 24 > data_end) return 0;
    
    __u32 sum = 0;
    
    // IPv4 Pseudo-Header
    sum += (ip->saddr >> 16) & 0xFFFF;
    sum += ip->saddr & 0xFFFF;
    sum += (ip->daddr >> 16) & 0xFFFF;
    sum += ip->daddr & 0xFFFF;
    sum += bpf_htons(IPPROTO_TCP);
    sum += bpf_htons(24); // Hardcoded 24-byte TCP length
    
    // Explicitly sum exactly 12 words of the TCP header (20 bytes header + 4 bytes MSS)
    __u16 *ptr = (__u16 *)tcp;
    sum += ptr[0]; sum += ptr[1]; sum += ptr[2]; sum += ptr[3]; sum += ptr[4];
    sum += ptr[5]; sum += ptr[6]; sum += ptr[7]; sum += ptr[8]; sum += ptr[9];
    sum += ptr[10]; sum += ptr[11]; // The 4 bytes of MSS options!

    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    return (__u16)~sum;
}

SEC("xdp")
int xdp_firewall_prog(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Parse Ethernet header
    struct ethhdr *eth = data;
    if (data + sizeof(*eth) > data_end) return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;

    // Parse IPv4 header
    struct iphdr *ip = data + sizeof(*eth);
    if (data + sizeof(*eth) + sizeof(*ip) > data_end) return XDP_PASS;

    __u32 src_ip = ip->saddr;
    __u8 proto = ip->protocol;

    // bpf_printk("1. PACKET ARRIVED: IP %x | Proto: %u\n", src_ip, proto);

    // Check Blocklist
    __u8 *blocked_reason = bpf_map_lookup_elem(&blocklist, &src_ip);
    if (blocked_reason) {
        // bpf_printk("2. FATAL: Dropped by Blocklist! Reason: %u\n", *blocked_reason);
        // record_action(ACTION_DROP);
        return XDP_DROP;
    }

    // Ping of Death
    if (proto == IPPROTO_ICMP) {
        __u16 frag_off_field = bpf_ntohs(ip->frag_off);
        
        // Check if the packet is fragmented (MF flag set) OR it has a non-zero offset
        if ((frag_off_field & IP_MF) || (frag_off_field & IP_OFFMASK)) {
            __u8 reason = REASON_PING_OF_DEATH;
            bpf_map_update_elem(&blocklist, &src_ip, &reason, BPF_ANY);
            record_action(ACTION_DROP);
            return XDP_DROP;
        }
    }

    // Smurf Attack
    if (proto == IPPROTO_ICMP) {
        struct icmphdr *icmp = data + sizeof(*eth) + sizeof(*ip);
        
        // Strict verifier bounds check before reading the ICMP header
        if (data + sizeof(*eth) + sizeof(*ip) + sizeof(*icmp) > data_end) {
            return XDP_PASS;
        }
        
        if (icmp->type == ICMP_ECHO) {
            // Convert destination IP to host byte order for easier octet parsing
            __u32 dst = bpf_ntohl(ip->daddr);
            
            // Check if destination is global broadcast (255.255.255.255) OR subnet broadcast (ending in .255)
            if (dst == 0xFFFFFFFF || (dst & 0xFF) == 0xFF) {
                __u8 reason = REASON_SMURF_ATTACK;
                // bpf_map_update_elem(&blocklist, &src_ip, &reason, BPF_ANY);
                record_action(ACTION_DROP);
                return XDP_DROP;
            }
        }
    }

    // Rate Limiting (UDP & ICMP)
    // if (proto == IPPROTO_UDP || proto == IPPROTO_ICMP) {
    //     struct rate_key rkey = { .src_ip = src_ip, .proto = proto };
    //     struct rate_val *rval = bpf_map_lookup_elem(&rate_state, &rkey);
    //     __u64 now = bpf_ktime_get_ns();

    //     if (!rval) {
    //         // First packet from this IP/Proto: initialize state
    //         struct rate_val new_val = { .count = 1, .window_start_ns = now };
    //         bpf_map_update_elem(&rate_state, &rkey, &new_val, BPF_ANY);
    //     } else {
    //         // Existing state: check if window expired
    //         if (now - rval->window_start_ns > WINDOW_SIZE_NS) {
    //             rval->count = 1;
    //             rval->window_start_ns = now;
    //         } else {
    //             rval->count++;
    //             __u64 threshold = (proto == IPPROTO_UDP) ? UDP_RATE_THRESHOLD : ICMP_RATE_THRESHOLD;
                
    //             // Threshold crossed: Block and Drop
    //             if (rval->count > threshold) {
    //                 __u8 reason = (proto == IPPROTO_UDP) ? REASON_UDP_FLOOD : REASON_ICMP_FLOOD;
    //                 bpf_map_update_elem(&blocklist, &src_ip, &reason, BPF_ANY);
    //                 record_action(ACTION_DROP);
    //                 return XDP_DROP;
    //             }
    //         }
    //     }
    // }

    // SYN AUTHENTICATION & WHITELIST
    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = data + sizeof(*eth) + sizeof(*ip);
        if (data + sizeof(*eth) + sizeof(*ip) + sizeof(*tcp) > data_end) return XDP_PASS;

        __u8 *tcp_flags = ((__u8 *)tcp) + 13;

        // bpf_printk("3. TCP DETECTED: Flags = 0x%x\n", *tcp_flags);

        // Whitelist Check
        __u64 *is_verified = bpf_map_lookup_elem(&verified_ips, &src_ip);
        if (is_verified) {
            // bpf_printk("4. PASS: IP is Whitelisted!\n");
            record_action(ACTION_PASS);
            return XDP_PASS;
        }

        // Unverified IP sends a pure SYN
        if ((*tcp_flags & TCP_SYN) && !(*tcp_flags & TCP_ACK)) {
            
            // // --- 1. GLOBAL RATE LIMITER (ANTI-AMPLIFICATION) ---
            // __u32 key = 0; // We only use index 0 for the global counter
            // struct rl_state *rl = bpf_map_lookup_elem(&global_syn_limit_map, &key);
            
            // if (rl) {
            //     __u64 now = bpf_ktime_get_ns();
                
            //     if (now - rl->last_time > ONE_SECOND_NS) {
            //         // More than 1 second passed, reset the global bucket
            //         rl->last_time = now;
            //         rl->count = 1;
            //     } else {
            //         // Still within the 1-second window, increment global count
            //         rl->count++;
            //         if (rl->count > MAX_GLOBAL_SYNS_PER_SEC) {
            //             // SERVER IS UNDER ATTACK. 
            //             // We hit the safe global limit. Drop all further SYNs to save CPU.
            //             // record_action(ACTION_DROP);
            //             return XDP_DROP;
            //         }
            //     }
            // }
            __u32 cookie = calc_syncookie(ip->saddr, ip->daddr, tcp->source, tcp->dest);
            
            // bpf_printk("XDP: Received SYN. Generated Cookie: %u\n", cookie);

            __be32 old_vals[3];
            __builtin_memcpy(old_vals, &tcp->seq, 12);

            tcp->ack_seq = bpf_htonl(bpf_ntohl(tcp->seq) + 1);
            tcp->seq = bpf_htonl(cookie);
            *tcp_flags = 0x12; 

            __be32 new_vals[3];
            __builtin_memcpy(new_vals, &tcp->seq, 12);

            __wsum sum = bpf_csum_diff(old_vals, 12, new_vals, 12, ~tcp->check);
            tcp->check = csum_fold_helper(sum);

            __u16 tmp_port = tcp->source;
            tcp->source = tcp->dest;
            tcp->dest = tmp_port;

            __u32 tmp_ip = ip->saddr;
            ip->saddr = ip->daddr;
            ip->daddr = tmp_ip;

            swap_mac(eth);
            record_action(ACTION_TX);
            return XDP_TX;
        }

        // STEP 3: Unverified IP sends an ACK
        if ((*tcp_flags & TCP_ACK) && !(*tcp_flags & TCP_SYN)) {
            __u32 expected_cookie = calc_syncookie(ip->saddr, ip->daddr, tcp->source, tcp->dest);
            __u32 received_cookie = bpf_ntohl(tcp->ack_seq) - 1;

            // bpf_printk("XDP: Received ACK! Expected: %u, Got: %u\n", expected_cookie, received_cookie);
            
            if (received_cookie == expected_cookie) {
                // bpf_printk("XDP: SUCCESS! IP Whitelisted. Sending RST.\n");
                
                __u64 now = bpf_ktime_get_ns();
                bpf_map_update_elem(&verified_ips, &src_ip, &now, BPF_ANY);

                __be32 old_vals[3];
                __builtin_memcpy(old_vals, &tcp->seq, 12);

                tcp->seq = tcp->ack_seq;
                *tcp_flags = 0x04;

                __be32 new_vals[3];
                __builtin_memcpy(new_vals, &tcp->seq, 12);

                __wsum sum = bpf_csum_diff(old_vals, 12, new_vals, 12, ~tcp->check);
                tcp->check = csum_fold_helper(sum);

                __u16 tmp_port = tcp->source;
                tcp->source = tcp->dest;
                tcp->dest = tmp_port;

                __u32 tmp_ip = ip->saddr;
                ip->saddr = ip->daddr;
                ip->daddr = tmp_ip;

                swap_mac(eth);
                record_action(ACTION_TX);
                return XDP_TX;
            } else {
                // bpf_printk("XDP: FAILED! Cookie mismatch. Dropping.\n");
                record_action(ACTION_DROP);
                return XDP_DROP;
            }
        }

        // bpf_printk("5. FATAL: TCP Packet fell through to default drop. Flags: 0x%x\n", *tcp_flags);
        record_action(ACTION_DROP);
        return XDP_DROP;
    }

    record_action(ACTION_PASS);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";