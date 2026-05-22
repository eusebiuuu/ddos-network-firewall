#!/bin/bash

DURATION=20
ATTACKER_IP="10.0.0.1"
VICTIM_IP="10.0.0.2"
AMPLIFIER_IP="10.0.0.3"
CLIENT_IP="10.0.0.4"
RESULTS_FILE="benchmark/results.csv"

SYN_FLOOD="hping3 -I veth-attacker -S -p 80 --flood --rand-source $VICTIM_IP"
POD_ATTACK="hping3 -I veth-attacker --icmp --frag -d 56000 --flood --rand-source $VICTIM_IP"
SMURF_ATTACK="hping3 -I veth-attacker --icmp --spoof $VICTIM_IP $AMPLIFIER_IP --flood"

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit
fi

echo "Scenario,CPU_SoftIRQ_%,Goodput_Mbps,Raw_RX_Packets" > $RESULTS_FILE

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
    local attack_cmd=$2      # NEW: Accept the specific attack command
    
    echo "=========================================="
    echo "Running Scenario: $scenario_name"
    
    # 1. THE TARGETS: Start the real iperf3 server, AND a dummy web server on Port 80!
    # The dummy server forces the Baseline TCP stack to allocate memory for the attack packets.
    ip netns exec victim iperf3 -s -D
    
    # Start a dummy HTTP server to force the Baseline TCP stack to allocate memory during floods
    ip netns exec victim python3 -m http.server 80 > /dev/null 2>&1 &
    PYTHON_PID=$!
    
    if [[ "$scenario_name" == XDP_* ]]; then
        # Wake up the network cables and trigger ARP resolution before the flood hits
        ip netns exec attacker nc -w 1 -z "$VICTIM_IP" 9999 2>/dev/null || true
        sleep 0.5
    fi

    # The "Sacrificial Knock": Force XDP to validate the SYN Cookie and whitelist the Client's IP
    ip netns exec client iperf3 -c "$VICTIM_IP" -t 1 > /dev/null 2>&1 || true
    sleep 0.5
    
    # Run the 10 Mbps throttled legitimate traffic in the background with a safety timeout
    ip netns exec client timeout $((DURATION + 5)) iperf3 -c "$VICTIM_IP" -b 10M -t "$DURATION" -J > "benchmark/iperf_${scenario_name}.json" 2>/dev/null &
    IPERF_PID=$!

    # 3. DDOS ATTACK: Maximum Volume pure flood
    echo "Waking up virtual cables..."
    ip netns exec attacker ping -c 1 -W 1 $VICTIM_IP > /dev/null 2>&1
    sleep 1 # Allow ARP to resolve and the interface to fully wake up
    
    for i in {1..4}; do
        ip netns exec attacker bash -c "$attack_cmd < /dev/null > /dev/null 2>&1 &"
    done
    # ip netns exec attacker $attack_cmd > /dev/null 2>&1 &
    # HPING_PID=$!

    mpstat -P ALL 1 $DURATION > benchmark/mpstat_$scenario_name.txt &
    MPSTAT_PID=$!

    # --- THE METRICS ENGINE: Read the physical interface packet counters ---
    RX_START=$(ip netns exec victim cat /sys/class/net/veth-victim/statistics/rx_packets)
    
    wait $IPERF_PID
    
    # Read the counters exactly when the test ends
    RX_END=$(ip netns exec victim cat /sys/class/net/veth-victim/statistics/rx_packets)
    RX_TOTAL=$((RX_END - RX_START))
    
    kill -9 $HPING_PID 2>/dev/null
    kill -9 $PYTHON_PID 2>/dev/null
    wait $MPSTAT_PID 2>/dev/null
    
    SOFT_COL=$(grep -i "CPU" benchmark/mpstat_$scenario_name.txt | head -n 1 | awk '{for(i=1;i<=NF;i++) if($i=="%soft") print i}')
    if [ -z "$SOFT_COL" ]; then SOFT_COL=8; fi 
    
    avg_softirq=$(grep "Average" benchmark/mpstat_$scenario_name.txt | grep "all" | awk -v col="$SOFT_COL" '{print $col}')
    goodput=$(/home/eusebiuu/.local/bin/uv run benchmarks_parser.py benchmark/iperf_$scenario_name.json)

    echo "$scenario_name,$avg_softirq,$goodput,$RX_TOTAL" >> $RESULTS_FILE
    
    # Print the final, undeniable proof to the console
    echo "Result: CPU SoftIRQ = $avg_softirq% | Goodput = $goodput Mbps"
    echo "Total Raw Packets Ingested by Victim: $RX_TOTAL packets"
    
    cleanup
}

echo "Starting Benchmark Suite..."
mkdir -p benchmark
cleanup

# --- GROUP 1: SYN FLOOD ---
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

# --- GROUP 3: SMURF ATTACK ---
run_attack_scenario "Baseline_Smurf" "$SMURF_ATTACK"

echo "Applying iptables Smurf drop rule..."
ip netns exec victim iptables -F 2>/dev/null
ip netns exec victim iptables -A INPUT -p icmp --icmp-type echo-request -d 10.0.0.255 -j DROP
run_attack_scenario "iptables_Smurf" "$SMURF_ATTACK"

echo "Attaching XDP Firewall to Victim AND Amplifier..."
# Protect the Victim (Endpoint Defense for SYN/PoD)
ip netns exec victim ./xdp_firewall veth-victim &
XDP_VIC_PID=$!

# Protect the Amplifier (Infrastructure Defense for Smurf)
ip netns exec amplifier ./xdp_firewall veth-amplifier &
XDP_AMP_PID=$!

sleep 2
run_attack_scenario "XDP_Smurf" "$SMURF_ATTACK"

# Clean up both firewalls
kill -9 $XDP_VIC_PID 2>/dev/null
kill -9 $XDP_AMP_PID 2>/dev/null

echo "=========================================="
echo "Benchmarks complete! Results saved to $RESULTS_FILE"
cat $RESULTS_FILE

