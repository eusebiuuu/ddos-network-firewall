#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

SEC("xdp")
int xdp_drop_prog(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    // Allow ARP so the attacker and client can find our MAC address
    if (eth->h_proto == bpf_htons(ETH_P_ARP)) {
        return XDP_PASS;
    }

    // Annihilate all other IP flood traffic instantly
    return XDP_DROP;
}
char _license[] SEC("license") = "GPL";