#!/bin/bash

DURATION=20
ATTACKER_IP="10.0.0.1"
VICTIM_IP="10.0.0.2"
CLIENT_IP="10.0.0.3"

SYN_FLOOD="hping3 -I veth-attacker -S -p 5201 --flood --rand-source $VICTIM_IP"
POD_ATTACK="hping3 -I veth-attacker --icmp --frag -d 56000 --flood --rand-source $VICTIM_IP"
SMURF_ATTACK="hping3 -I veth-attacker --icmp --spoof $VICTIM_IP 10.0.0.255 --flood"

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit
fi

cleanup() {
    echo "Restarting environment..."
    pkill -9 -f iperf3 2>/dev/null
    pkill -9 -f hping3 2>/dev/null
    pkill -9 -f mpstat 2>/dev/null
    
    # Re-run the setup script to completely destroy and rebuild the netns and veth pairs
    ./scripts/setup_testenv.sh > /dev/null 2>&1
    
    # Give the kernel a moment to settle the new routing tables
    sleep 3
}

run_attack_scenario() {
    local scenario_name=$1
    local attack_cmd=$2
    RESULTS_FILE="benchmark/results_$scenario_name.csv"

    echo "Scenario,CPU_SoftIRQ_%,Goodput_Mbps,Raw_RX_Bytes" > $RESULTS_FILE

    echo "=========================================="
    echo "Running Scenario: $scenario_name"
    
    # 1. THE TARGETS
    ip netns exec victim taskset -c 2 iperf3 -s -D
    ip netns exec victim taskset -c 2 python3 -m http.server 80 > /dev/null 2>&1 &
    PYTHON_PID=$!

    ip netns exec victim iptables -A INPUT -m conntrack --ctstate NEW -j ACCEPT
    ip netns exec victim sysctl -w net.core.netdev_budget=2000 > /dev/null 2>&1
    ip netns exec victim sysctl -w net.core.netdev_budget_usecs=10000 > /dev/null 2>&1

    # ip netns exec victim sysctl -w net.ipv4.tcp_max_syn_backlog=2048 > /dev/null 2>&1
    # ip netns exec victim sysctl -w net.core.somaxconn=2048 > /dev/null 2>&1

    ip netns exec victim sysctl -w net.core.default_qdisc=fq > /dev/null 2>&1
    ip netns exec client sysctl -w net.core.default_qdisc=fq > /dev/null 2>&1
    
    # Step 2: Enable the BBR algorithm
    ip netns exec victim sysctl -w net.ipv4.tcp_congestion_control=bbr > /dev/null 2>&1
    ip netns exec client sysctl -w net.ipv4.tcp_congestion_control=bbr > /dev/null 2>&1

    # ==========================================
    # 2. WAKE UP VIRTUAL CABLES (MUST HAPPEN FIRST)
    # ==========================================
    echo "Waking up virtual cables and resolving ARP..."
    # Ping from Attacker to Victim to establish MAC addresses
    ip netns exec attacker ping -c 1 -W 1 $VICTIM_IP > /dev/null 2>&1
    # Ping from Client to Victim to establish MAC addresses
    ip netns exec client ping -c 1 -W 1 $VICTIM_IP > /dev/null 2>&1

    ip netns exec victim ip route add default via $ATTACKER_IP > /dev/null 2>&1

    ip netns exec victim bash -c 'echo 2 > /sys/class/net/veth-victim/queues/rx-0/rps_cpus'

    # ip netns exec victim ip link set dev veth-victim txqueuelen 100000 > /dev/null 2>&1
    # ip netns exec client ip link set dev veth-client txqueuelen 100000 > /dev/null 2>&1
    # ip netns exec attacker ip link set dev veth-attacker txqueuelen 100000 > /dev/null 2>&1
    sleep 1 
    
    # ==========================================
    # 3. START THE DDOS ATTACK
    # ==========================================
    echo "Initiating DDoS flood..."
    ATTACK_PIDS=()
    
    # Check if we are using the kernel-space pktgen script or user-space hping3
    if [[ "$attack_cmd" == *"pktgen"* ]]; then
        # pktgen is a kernel module, it only needs to be triggered once
        ip netns exec attacker $attack_cmd
    else
        # hping3 is user-space, so we parallelize it across 4 threads
        for i in {1..4}; do
            ip netns exec attacker taskset -c 0 $attack_cmd > /dev/null 2>&1 &
            ATTACK_PIDS+=($!)
        done
    fi
    
    # ==========================================
    # 4. THE SATURATION WINDOW (CRITICAL)
    # ==========================================
    # Force the script to wait 2 seconds. 
    # This guarantees the 100,000-slot SYN backlog on port 5201 is 100% full.
    echo "Saturating memory queues..."
    sleep 2

    # ==========================================
    # 5. START METRICS & LAUNCH CLIENT
    # ==========================================
    echo "Launching legitimate client into the flood..."
    
    # Start capturing metrics right as the client tries to connect
    mpstat -P ALL 1 $DURATION > benchmark/mpstat_$scenario_name.txt &
    MPSTAT_PID=$!
    
    RX_START=$(ip netns exec victim cat /sys/class/net/veth-victim/statistics/rx_packets)
    BYTES_START=$(ip netns exec victim cat /sys/class/net/veth-victim/statistics/rx_bytes)

    if [[ "$scenario_name" == XDP_* ]]; then
        # The Sacrificial Knock
        ip netns exec client timeout 2 iperf3 -c "$VICTIM_IP" -t 1 > /dev/null 2>&1 || true
        sleep 0.5
    fi
    
    # Launch the Goodput measurement - Kernel sees SYN and panics, but it whitelists the IP address
    ip netns exec client timeout $((DURATION + 5)) iperf3 -c "$VICTIM_IP" -p 5201 -b 10M -t "$DURATION" -J > "benchmark/iperf_${scenario_name}.json" 2>/dev/null &
    IPERF_PID=$!

    # 6. SYNCHRONIZE AND WAIT
    wait $IPERF_PID
    
    RX_END=$(ip netns exec victim cat /sys/class/net/veth-victim/statistics/rx_packets)
    BYTES_END=$(ip netns exec victim cat /sys/class/net/veth-victim/statistics/rx_bytes)
    
    RX_TOTAL=$((RX_END - RX_START))
    BYTES_TOTAL=$((BYTES_END - BYTES_START))
    
    # 7. TEARDOWN
    kill "${ATTACK_PIDS[@]}" 2>/dev/null || true
    kill -9 $PYTHON_PID 2>/dev/null
    wait $MPSTAT_PID 2>/dev/null
    ip netns exec attacker bash -c 'echo "stop" > /proc/net/pktgen/pgctrl' 2>/dev/null || true

    SOFT_COL=$(grep -i "CPU" benchmark/mpstat_$scenario_name.txt | head -n 1 | awk '{for(i=1;i<=NF;i++) if($i=="%soft") print i}')
    if [ -z "$SOFT_COL" ]; then SOFT_COL=8; fi
    
    avg_softirq=$(grep "Average" benchmark/mpstat_$scenario_name.txt | awk -v col="$SOFT_COL" '$2 == "1" {print $col}')
    goodput=$(/home/eusebiuu/.local/bin/uv run scripts/benchmarks_parser.py benchmark/iperf_$scenario_name.json)

    echo "$scenario_name,$avg_softirq,$goodput,$BYTES_TOTAL" >> $RESULTS_FILE
    
    echo "Result: CPU SoftIRQ = $avg_softirq% | Goodput = $goodput Mbps"
    echo "Total Raw Packets Ingested by Victim: $RX_TOTAL packets"
    echo "Total Raw Bytes Ingested by Victim: $BYTES_TOTAL packets"

    cleanup
}

echo "Starting Benchmark Suite..."
mkdir -p benchmark
cleanup

# # --- GROUP 1: SYN FLOOD ---
# run_attack_scenario "Baseline_SYN" "$SYN_FLOOD"

# echo "Applying iptables SYN drop rule..."
# ip netns exec victim iptables -A INPUT -p tcp --dport 80 -j DROP
# run_attack_scenario "iptables_SYN" "$SYN_FLOOD"

# echo "Attaching XDP Firewall..."
# ip netns exec victim ./xdp_firewall veth-victim &
# XDP_PID=$!
# sleep 2
# run_attack_scenario "XDP_SYN" "$SYN_FLOOD"
# kill -9 $XDP_PID 2>/dev/null

# # --- GROUP 2: PING OF DEATH ---
# run_attack_scenario "Baseline_PoD" "$POD_ATTACK"

# echo "Applying iptables PoD drop rule..."
# ip netns exec victim iptables -F 2>/dev/null
# ip netns exec victim iptables -A INPUT -p icmp -f -j DROP
# run_attack_scenario "iptables_PoD" "$POD_ATTACK"

# ip netns exec victim ./xdp_firewall veth-victim &
# XDP_PID=$!
# sleep 2
# run_attack_scenario "XDP_PoD" "$POD_ATTACK"
# kill -9 $XDP_PID 2>/dev/null

# # --- GROUP 3: SMURF ATTACK ---
# run_attack_scenario "Baseline_Smurf" "$SMURF_ATTACK"

# echo "Applying iptables Smurf drop rule..."
# ip netns exec victim iptables -F 2>/dev/null
# ip netns exec victim iptables -A INPUT -p icmp --icmp-type echo-request -d 10.0.0.255 -j DROP
# run_attack_scenario "iptables_Smurf" "$SMURF_ATTACK"

echo "Attaching XDP Firewall to Victim AND SWITCH..."

ip netns exec victim ./xdp_firewall veth-victim &
XDP_VIC_PID=$!

sudo ip -n switch link set dev br-att xdp off
ip netns exec switch ./xdp_firewall br-att &
XDP_BR_PID=$!

sleep 2

run_attack_scenario "XDP_Smurf" "$SMURF_ATTACK"

kill -9 $XDP_VIC_PID 2>/dev/null
kill -9 $XDP_BR_PID 2>/dev/null

echo "=========================================="
echo "Benchmarks complete! Results saved to results_*.csv files"

