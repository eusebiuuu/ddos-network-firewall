#!/bin/bash

DURATION=30
ATTACKER_IP="10.0.0.1"
VICTIM_IP="10.0.0.2"
RESULTS_FILE="benchmark/results.csv"

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit
fi

echo "Scenario,CPU_SoftIRQ_%,Goodput_Mbps,Raw_RX_Packets" > $RESULTS_FILE

cleanup() {
    echo "Tearing down and rebuilding pristine environment..."
    # Force kill any lingering processes
    pkill -9 -f iperf3 2>/dev/null
    pkill -9 -f hping3 2>/dev/null
    pkill -9 -f mpstat 2>/dev/null
    
    # Re-run the setup script to completely destroy and rebuild the netns and veth pairs
    ./scripts/setup_testenv.sh > /dev/null 2>&1
    
    # Give the kernel a moment to settle the new routing tables
    sleep 3
}

run_scenario() {
    local scenario_name=$1
    echo "=========================================="
    echo "Running Scenario: $scenario_name"
    
    # 1. THE TARGETS: Start the real iperf3 server, AND a dummy web server on Port 80!
    # The dummy server forces the Baseline TCP stack to allocate memory for the attack packets.
    ip netns exec victim iperf3 -s -D
    ip netns exec victim python3 -m http.server 80 > /dev/null 2>&1 &
    PYTHON_PID=$!
    
    if [ "$scenario_name" == "XDP_Full" ]; then
        ip netns exec attacker nc -w 1 -z $VICTIM_IP 9999 2>/dev/null
        sleep 0.5
    fi
    
    # 2. LEGITIMATE TRAFFIC: Throttled to 1 Mbps
    ip netns exec attacker timeout $((DURATION + 5)) iperf3 -c $VICTIM_IP -b 10M -t $DURATION -J > benchmark/iperf_$scenario_name.json 2>/dev/null &
    IPERF_PID=$!

    # 3. DDOS ATTACK: Maximum Volume pure flood
    ip netns exec attacker ping -c 1 $VICTIM_IP > /dev/null 2>&1
    sleep 0.2
    ip netns exec attacker hping3 -I veth-attacker -S -p 80 --flood --rand-source $VICTIM_IP > /dev/null 2>&1 &
    HPING_PID=$!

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

# --- Scenario 1: Baseline ---
run_scenario "Baseline"

# --- Scenario 2: iptables ---
echo "Applying iptables drop rule (Targeted Mitigation)..."
# We drop the attack traffic (Port 80) but allow legitimate traffic (Port 5201)
ip netns exec victim iptables -A INPUT -p tcp --dport 80 -j DROP
run_scenario "iptables"

# --- Scenario 3: XDP Pass-Only ---
echo "Attaching XDP Pass-Only program..."
ip netns exec victim ip link set dev veth-victim xdp obj src/xdp_pass.bpf.o sec xdp
run_scenario "XDP_Pass"
ip netns exec victim ip link set dev veth-victim xdp off

# --- Scenario 4: XDP Full Protection ---
echo "Attaching XDP Firewall (Full Protection)..."
ip netns exec victim ./xdp_firewall &
FW_PID=$!
sleep 2
run_scenario "XDP_Full"
kill $FW_PID 2>/dev/null

echo "=========================================="
echo "Benchmarks complete! Results saved to $RESULTS_FILE"
cat $RESULTS_FILE