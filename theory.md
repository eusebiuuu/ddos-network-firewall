User space program responsibilities: load and 
Working with maps: per CPU maps
Pinning: require mounting, reloading issues
VLAN: offloads
IPv4 is variable
Changing the tcp or udp headers affect the checksum
Ethernet -> IP/IPv6 -> ICMP / TCP / UDP
Redirection and xdp programs on both peers

Since you can't hardcode numbers like 13 or 14 (because they might change if you reboot or recreate the environment), XDP developers usually use BPF Maps to store these indices.

llvm-objdump -S xdp_pass_kern.o

sudo ip link set dev lo xdpgeneric obj xdp_pass_kern.o sec xdp
sudo ip link show dev lo
sudo ip link set dev lo xdpgeneric off
sudo ip link show dev lo

sudo ./xdp_loader --help
sudo ./xdp_loader --dev
sudo ./xdp_loader --dev veth-basic02 --unload-all
sudo ./xdp_loader --dev veth-basic02 --progname xdp_drop_func

sudo ../testenv/testenv.sh setup --name veth-basic02
sudo ../testenv/testenv.sh enter --name veth-basic02

sudo perf record -a -e xdp:xdp_exception sleep 4
sudo perf record -a -e xdp:xdp_exception sleep 4
sudo ./xdp_load_and_stats --dev lo
sudo ./xdp_load_and_stats --dev lo --unload-all

sudo xdp-loader unload -a lo
sudo xdp-loader status lo
sudo xdp-loader load -m skb lo xdp_prog_kern.o
sudo xdp-loader status

ip -6 addr show
ls -R /sys/fs/bpf/

t exec -- socat - 'udp6:[fc00:dead:cafe:1002::1]:2000'
t setup -n test

sudo xdp-loader load left xdp_prog_kern.o --prog-name xdp_redirect_func --pin-path /sys/fs/bpf/left


Think of a Network Namespace (netns) as a completely isolated room. Inside that room, you have your own private routing table, firewall (iptables), and interface list.

- Why use them? They allow you to simulate a whole network of multiple computers on a single machine.
- In your project: When you run t setup, you create a namespace (the "inside"). Your main terminal is the "outside" (the Host).

Since namespaces are isolated rooms, they need a way to talk to each other. A Virtual Ethernet (veth) pair is a virtual cable with two ends.

    The "Peers": A veth pair always has two ends. For example, veth0 might be inside the namespace, and veth-basic02 is the peer on the Host side.

    The Magic: Anything sent into veth0 instantly pops out of veth-basic02.


This is a critical concept for your current studies: Standard XDP only runs on Ingress.



### Victim

- sudo ip netns exec victim ./xdp_firewall

### Attacker

- sudo ip netns exec attacker ping -f 10.0.0.2
- sudo ip netns exec attacker hping3 -S -p 80 --flood 10.0.0.2


### Victim Control

- sudo ip netns exec victim netstat -antp
- sudo ip netns exec victim ./xdp_firewall --unblock 10.0.0.1

sudo cat /sys/kernel/debug/tracing/trace_pipe