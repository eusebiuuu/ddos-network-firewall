#!/bin/bash

# Ensure we are running as root
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit
fi

echo "Cleaning up old XDP test environment..."
# 1. TEARDOWN: Delete the namespaces (this automatically deletes the veth pairs inside them)
ip netns del attacker 2>/dev/null
ip netns del victim 2>/dev/null

echo "Setting up fresh XDP test environment..."

# 2. BPF Filesystem Mount
sudo mkdir -p /run/bpf
if ! mount | grep -q "/run/bpf"; then
    echo "Mounting shared BPF filesystem at /run/bpf..."
    sudo mount -t bpf bpf /run/bpf
fi

# 3. Create Network Namespaces
ip netns add attacker
ip netns add victim

# 4. Create veth pair (virtual patch cable)
ip link add veth-attacker type veth peer name veth-victim

# 5. Move veth endpoints to their respective namespaces
ip link set veth-attacker netns attacker
ip link set veth-victim netns victim

# 6. Assign IP addresses and bring interfaces up
ip -n attacker addr add 10.0.0.1/24 dev veth-attacker
ip -n victim addr add 10.0.0.2/24 dev veth-victim

ip -n attacker link set veth-attacker up
ip -n victim link set veth-victim up

# 7. Bring up loopback interfaces
ip -n attacker link set lo up
ip -n victim link set lo up

# --- THE FIX: Disable Checksum Offloading and Strict Routing ---
ip netns exec attacker ethtool -K veth-attacker rx off tx off gro off tso off gso off
ip netns exec victim ethtool -K veth-victim rx off tx off gro off tso off gso off
ip netns exec attacker sysctl -w net.ipv4.conf.all.rp_filter=0 > /dev/null
ip netns exec attacker sysctl -w net.ipv4.conf.veth-attacker.rp_filter=0 > /dev/null

ip netns exec attacker ip link set dev veth-attacker gso_max_size 1500 gso_max_segs 1
ip netns exec victim ip link set dev veth-victim gso_max_size 1500 gso_max_segs 1

# --- THE FIX: Disable TCP Timestamps to prevent SYN-ACK drops ---
ip netns exec attacker sysctl -w net.ipv4.tcp_timestamps=0 > /dev/null

ip netns exec attacker ip link set dev veth-attacker xdp obj src/xdp_pass.bpf.o sec xdp

ip netns exec victim sysctl -w net.core.netdev_max_backlog=100000 > /dev/null
ip netns exec victim sysctl -w net.ipv4.tcp_max_syn_backlog=100000 > /dev/null

# --- THE KERNEL VULNERABILITY FIX ---
# Disable the Linux kernel's built-in SYN cookies.
# This forces the Baseline to actually try and allocate memory for the 7 million fake packets.
ip netns exec victim sysctl -w net.ipv4.tcp_syncookies=0 > /dev/null

# --- SMURF ATTACK SIMULATION ---
# Allow the attacker to send ICMP Echo requests to the broadcast address
ip netns exec attacker sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=0 > /dev/null

echo "Environment ready!"
echo "Attacker IP: 10.0.0.1"
echo "Victim IP:   10.0.0.2"