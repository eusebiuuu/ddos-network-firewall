#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800

SEC("xdp")
int host_bridge_shield(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if (data + sizeof(*eth) > data_end) return XDP_PASS;

    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = data + sizeof(*eth);
        if (data + sizeof(*eth) + sizeof(*ip) > data_end) return XDP_PASS;

        __u32 dst_ip = bpf_ntohl(ip->daddr);

        // THE INFRASTRUCTURE SHIELD: Drop Global & Subnet Broadcasts
        if (dst_ip == 0xFFFFFFFF || (dst_ip & 0xFF) == 0xFF) {
            // Drop it before the Linux Bridge even knows it exists
            return XDP_DROP; 
        }
    }

    // It is unicast traffic. Let it pass into the Bridge.
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";