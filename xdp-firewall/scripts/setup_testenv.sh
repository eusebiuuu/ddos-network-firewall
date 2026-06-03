#!/bin/bash

# Ensure we are running as root
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit
fi

echo "Cleaning up old XDP test environment..."
ip netns del switch 2>/dev/null
ip netns del attacker 2>/dev/null
ip netns del victim 2>/dev/null
ip netns del amplifier 2>/dev/null
ip netns del client 2>/dev/null

echo "Setting up fresh XDP test environment..."

# 0. BPF Filesystem Mount
sudo mkdir -p /run/bpf
if ! mount | grep -q "/run/bpf"; then
    echo "Mounting shared BPF filesystem at /run/bpf..."
    sudo mount -t bpf bpf /run/bpf
fi

# 1. Create the Namespaces
ip netns add attacker
ip netns add victim
ip netns add amplifier
ip netns add switch
ip netns add client

# 2. Create the Virtual Switch (Bridge)
ip netns exec switch ip link add br0 type bridge
ip netns exec switch ip link set br0 up

# 3. Create the Virtual Cables (veth pairs)
ip link add veth-attacker type veth peer name br-att
ip link add veth-victim type veth peer name br-vic
ip link add veth-amplifier type veth peer name br-amp
ip link add veth-client type veth peer name br-cli
ip netns exec victim bash -c 'echo 2 > /sys/class/net/veth-victim/queues/rx-0/rps_cpus'

# 4. Plug the cables into the computers
ip link set veth-attacker netns attacker
ip link set veth-victim netns victim
ip link set veth-amplifier netns amplifier
ip link set veth-client netns client

# 5. Plug the other ends into the Switch namespace
ip link set br-att netns switch
ip link set br-vic netns switch
ip link set br-amp netns switch
ip link set br-cli netns switch

# ip netns exec switch ip link set br-cli promisc on
# ip netns exec switch ip link set br-att promisc on
# ip netns exec switch ip link set br-vic promisc on
# ip netns exec switch ip link set br-amp promisc on

# 6. Attach the cables to the Bridge
ip netns exec switch ip link set br-att master br0
ip netns exec switch ip link set br-vic master br0
ip netns exec switch ip link set br-amp master br0
ip netns exec switch ip link set br-cli master br0

# ip netns exec switch bridge link set dev br-cli learning off
# ip netns exec switch bridge link set dev br-att learning off
# ip netns exec switch bridge link set dev br-vic learning off
# ip netns exec switch bridge link set dev br-amp learning off

ip netns exec switch ip link set br0 type bridge stp_state 0

# 7. Bring everything UP
ip netns exec switch ip link set br-att up
ip netns exec switch ip link set br-vic up
ip netns exec switch ip link set br-amp up
ip netns exec switch ip link set br-cli up
ip netns exec client ip link set veth-client up
ip netns exec client ip link set lo up
ip netns exec attacker ip link set veth-attacker up
ip netns exec victim ip link set veth-victim up
ip netns exec amplifier ip link set veth-amplifier up
ip netns exec attacker ip link set lo up
ip netns exec victim ip link set lo up
ip netns exec amplifier ip link set lo up

# ip netns exec switch ip link set dev br-cli xdp obj src/xdp_pass.bpf.o sec xdp > /dev/null 2>&1
# ip netns exec switch ip link set dev br-att xdp obj src/xdp_switch_shield.bpf.o sec xdp
# # ip netns exec switch ip link set dev br-att xdp obj src/xdp_pass.bpf.o sec xdp > /dev/null 2>&1
# ip netns exec switch ip link set dev br-vic xdp obj src/xdp_pass.bpf.o sec xdp > /dev/null 2>&1
# ip netns exec switch ip link set dev br-amp xdp obj src/xdp_pass.bpf.o sec xdp > /dev/null 2>&1

ip -n switch link set dev br-cli xdp obj src/xdp_pass.bpf.o sec xdp
ip -n switch link set dev br-att xdp obj src/xdp_pass.bpf.o sec xdp
# ip -n switch link set dev br-att xdp obj src/xdp_switch_shield.bpf.o sec xdp
ip -n switch link set dev br-vic xdp obj src/xdp_pass.bpf.o sec xdp
ip -n switch link set dev br-amp xdp obj src/xdp_pass.bpf.o sec xdp

ip netns exec victim bash -c 'echo ffffffff > /sys/class/net/veth-victim/queues/rx-0/rps_cpus' 2>/dev/null

# 8. Assign IP Addresses
ip netns exec attacker ip addr add 10.0.0.1/24 dev veth-attacker
ip netns exec victim ip addr add 10.0.0.2/24 dev veth-victim
ip netns exec amplifier ip addr add 10.0.0.3/24 dev veth-amplifier
ip netns exec client ip addr add 10.0.0.4/24 dev veth-client

# 9. Configure Hardware Offloading (The Apples-to-Apples rules)
for ns in attacker victim amplifier; do
    ip netns exec $ns ethtool -K veth-$ns rx off tx off gro off tso off gso off > /dev/null 2>&1
    ip netns exec $ns ip link set dev veth-$ns gso_max_size 1500 gso_max_segs 1 > /dev/null 2>&1
done

ip netns exec client ethtool -K veth-client rx off tx off gro off tso off gso off tx-checksum-ip-generic off > /dev/null 2>&1

for dev in br-att br-vic br-amp br-cli br0; do
    ip netns exec switch ethtool -K $dev rx off tx off gro off tso off gso off > /dev/null 2>&1
done

ip netns exec attacker ip link set dev veth-attacker xdp obj src/xdp_pass.bpf.o sec xdp

# 10. Configure Kernel Defenses & Smurf Rules
ip netns exec victim sysctl -w net.ipv4.tcp_syncookies=0 > /dev/null
ip netns exec victim sysctl -w net.core.netdev_max_backlog=100000 > /dev/null
ip netns exec victim sysctl -w net.ipv4.tcp_max_syn_backlog=100000 > /dev/null

# ip netns exec victim sysctl -w net.ipv4.conf.all.rp_filter=0 > /dev/null 2>&1
# ip netns exec victim sysctl -w net.ipv4.conf.veth-victim/rp_filter=0 > /dev/null 2>&1

# # Blow open the connection queues so the kernel tries to process everything
# ip netns exec victim sysctl -w net.ipv4.tcp_max_syn_backlog=100000 > /dev/null 2>&1
# ip netns exec victim sysctl -w net.core.somaxconn=100000 > /dev/null 2>&1

# # Increase maximum network receive memory allocation
# ip netns exec victim sysctl -w net.core.rmem_max=67108864 > /dev/null 2>&1
# ip netns exec victim sysctl -w net.ipv4.tcp_rmem="4096 87380 67108864" > /dev/null 2>&1

# Force the CPU to process 10,000 packets per cycle instead of 300
ip netns exec victim sysctl -w net.core.netdev_budget=10000 > /dev/null
# Force the CPU to spend up to 50,000 microseconds in SoftIRQ before sleeping
ip netns exec victim sysctl -w net.core.netdev_budget_usecs=50000 > /dev/null

# Make the Amplifier vulnerable to Smurf Attacks (so it replies to broadcasts)
# ip netns exec amplifier sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=0 > /dev/null
# ip netns exec victim sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=0 > /dev/null

ip netns exec victim sysctl -w net.ipv4.tcp_syncookies=0 > /dev/null 2>&1

# --- THE FIX: Disable Checksum Offloading and Strict Routing ---
ip netns exec attacker sysctl -w net.ipv4.conf.all.rp_filter=0 > /dev/null
ip netns exec attacker sysctl -w net.ipv4.conf.veth-attacker.rp_filter=0 > /dev/null
ip netns exec client sysctl -w net.ipv4.conf.all.rp_filter=0 > /dev/null
ip netns exec client sysctl -w net.ipv4.conf.veth-client.rp_filter=0 > /dev/null
ip netns exec victim sysctl -w net.ipv4.conf.all.rp_filter=0 > /dev/null
ip netns exec victim sysctl -w net.ipv4.conf.veth-victim.rp_filter=0 > /dev/null

ip netns exec attacker sysctl -w net.ipv4.tcp_timestamps=0 > /dev/null
ip netns exec client sysctl -w net.ipv4.tcp_timestamps=0 > /dev/null
# ip netns exec client iptables -t mangle -A POSTROUTING -p tcp -j CHECKSUM --checksum-fill

echo "Environment ready!"
echo "Attacker IP:  10.0.0.1"
echo "Victim IP:    10.0.0.2"
echo "Amplifier IP: 10.0.0.3"
echo "Client IP:    10.0.0.4"

