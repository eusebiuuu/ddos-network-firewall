#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "common.h"
#include "xdp_firewall.skel.h"

/* The location in the BPF virtual filesystem where we will pin our map */
#define PIN_PATH "/run/bpf/xdp_firewall_blocklist"

static volatile bool exiting = false;

static void sig_handler(int sig) {
    exiting = true;
}

int main(int argc, char **argv) {
    struct xdp_firewall_bpf *skel;
    int ifindex;
    const char *ifname = "veth-victim";

    /* --- Handle --unblock CLI Flag --- */
    if (argc >= 3 && strcmp(argv[1], "--unblock") == 0) {
        __u32 ip_to_unblock;
        if (inet_pton(AF_INET, argv[2], &ip_to_unblock) != 1) {
            fprintf(stderr, "Invalid IP address format: %s\n", argv[2]);
            return 1;
        }

        /* 
         * FIX: Do not load a new skeleton. Instead, fetch the file descriptor
         * of the map that the running daemon pinned to the filesystem.
         */
        int blocklist_fd = bpf_obj_get(PIN_PATH);
        if (blocklist_fd < 0) {
            fprintf(stderr, "Error: Could not find pinned blocklist at %s. Is the firewall daemon running?\n", PIN_PATH);
            return 1;
        }

        if (bpf_map_delete_elem(blocklist_fd, &ip_to_unblock) == 0) {
            printf("Successfully unblocked IP: %s\n", argv[2]);
        } else {
            printf("IP %s was not in the blocklist.\n", argv[2]);
        }
        
        close(blocklist_fd);
        return 0; /* Exit immediately after unblocking */
    }

    /* --- Standard Daemon Mode --- */
    if (argc > 1) {
        ifname = argv[1];
    }

    ifindex = if_nametoindex(ifname);
    if (!ifindex) {
        fprintf(stderr, "Failed to get ifindex of %s.\n", ifname);
        return 1;
    }

    skel = xdp_firewall_bpf__open_and_load();
    if (!skel) return 1;

    struct bpf_link *link = bpf_program__attach_xdp(skel->progs.xdp_firewall_prog, ifindex);
    if (!link) {
        xdp_firewall_bpf__destroy(skel);
        return 1;
    }
    skel->links.xdp_firewall_prog = link;

    /* --- eBPF Map Pinning --- */
    /* Remove stale pin if it exists from a previous crash/bad shutdown */
    unlink(PIN_PATH);
    
    /* Pin the map to the BPF filesystem so the CLI process can access it */
    if (bpf_map__pin(skel->maps.blocklist, PIN_PATH) != 0) {
        fprintf(stderr, "Warning: Failed to pin blocklist map to %s\n", PIN_PATH);
    }

    printf("Firewall running on %s (ICMP max: %d/s, UDP max: %d/s). Press Ctrl+C to stop.\n", 
            ifname, ICMP_RATE_THRESHOLD, UDP_RATE_THRESHOLD);
    
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    int ncpus = libbpf_num_possible_cpus();
    __u64 *values_pass = calloc(ncpus, sizeof(__u64));
    __u64 *values_drop = calloc(ncpus, sizeof(__u64));
    __u64 *values_tx   = calloc(ncpus, sizeof(__u64)); /* Added for TX */
    int stats_fd = bpf_map__fd(skel->maps.stats);

    while (!exiting) {
        sleep(2);
        __u32 key_pass = ACTION_PASS;
        __u32 key_drop = ACTION_DROP;
        __u32 key_tx   = ACTION_TX; /* Added for TX */
        __u64 total_pass = 0, total_drop = 0, total_tx = 0;

        /* Lookup all three stats */
        if (bpf_map_lookup_elem(stats_fd, &key_pass, values_pass) == 0 &&
            bpf_map_lookup_elem(stats_fd, &key_drop, values_drop) == 0 &&
            bpf_map_lookup_elem(stats_fd, &key_tx, values_tx) == 0) {
            
            for (int i = 0; i < ncpus; i++) {
                total_pass += values_pass[i];
                total_drop += values_drop[i];
                total_tx   += values_tx[i];
            }
            /* Updated print statement to include TX */
            printf("Packets [Passed: %llu | Dropped: %llu | TX (SYN Cookies): %llu]\n", 
                    total_pass, total_drop, total_tx);
        }
    }

    free(values_pass);
    free(values_drop);
    free(values_tx);
    
    /* Unpin the map so we don't leave garbage behind in the filesystem */
    unlink(PIN_PATH);
    
    xdp_firewall_bpf__destroy(skel);
    printf("Detached XDP program.\n");
    return 0;
}
