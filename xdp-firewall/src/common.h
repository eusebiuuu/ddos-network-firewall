#ifndef __COMMON_H
#define __COMMON_H

/* Action indices for our stats PERCPU_ARRAY map */
#define ACTION_PASS 0
#define ACTION_DROP 1
#define ACTION_TX   2
#define MAX_ACTIONS 3

/* Block reasons for logging */
#define REASON_UDP_FLOOD  1
#define REASON_ICMP_FLOOD 2

/* Rate limiting thresholds */
#define UDP_RATE_THRESHOLD  10000
#define ICMP_RATE_THRESHOLD 100
#define WINDOW_SIZE_NS      1000000000ULL /* 1 second in nanoseconds */

/* Key for the rate limit state map */
struct rate_key {
    __u32 src_ip;
    __u8 proto;
};

/* Value for the rate limit state map */
struct rate_val {
    __u64 count;
    __u64 window_start_ns;
};

#endif /* __COMMON_H */