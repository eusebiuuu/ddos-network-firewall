#!/bin/bash

DURATION=20
ATTACKER_IP="10.0.0.1"
VICTIM_IP="10.0.0.2"
RESULTS_FILE="benchmark/results.csv"

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit
fi

echo "Scenario,CPU_SoftIRQ_%,Goodput_Mbps" > $RESULTS_FILE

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
    
    ip netns exec victim iperf3 -s -D
    
    # 1. LEGITIMATE TRAFFIC: Wrap iperf3 in a loop so it retries after receiving the XDP RST authentication packet
    if [ "$scenario_name" == "XDP_Full" ]; then
        # The Authentication Probe: Send a dummy connection to solve the SYN-Cookie challenge 
        # and securely register our IP in the eBPF Whitelist map.
        ip netns exec attacker nc -w 1 -z $VICTIM_IP 5201 2>/dev/null
        sleep 0.5
    fi
    ip netns exec attacker timeout 1 iperf3 -c $VICTIM_IP -t $DURATION -J > benchmark/iperf_$scenario_name.json 2>/dev/null &
    IPERF_PID=$!

    # Small delay to ensure iperf3 establishes its connection before the flood hits
    sleep 1 

    # 2. DDOS ATTACK: Flood with random spoofed IPs so they hit the XDP cookie challenge
    # ip netns exec attacker hping3 -S -p 80 -i u100 --rand-source $VICTIM_IP > /dev/null 2>&1 &
    ip netns exec attacker timeout $DURATION hping3 -S -p 80 --flood --rand-source $VICTIM_IP > /dev/null 2>&1 &
    HPING_PID=$!

    # 3. METRICS: Measure CPU SoftIRQ for the duration
    mpstat -P ALL 1 $DURATION > benchmark/mpstat_$scenario_name.txt &
    MPSTAT_PID=$!

    wait $IPERF_PID
    
    kill -9 $HPING_PID 2>/dev/null
    wait $MPSTAT_PID 2>/dev/null
    
    # --- FIX: Dynamically find the %soft column to prevent layout errors ---
    SOFT_COL=$(grep -i "CPU" benchmark/mpstat_$scenario_name.txt | head -n 1 | awk '{for(i=1;i<=NF;i++) if($i=="%soft") print i}')
    if [ -z "$SOFT_COL" ]; then SOFT_COL=8; fi # Fallback if parsing fails
    
    avg_softirq=$(grep "Average" benchmark/mpstat_$scenario_name.txt | grep "all" | awk -v col="$SOFT_COL" '{print $col}')
    goodput=$(/home/eusebiuu/.local/bin/uv run benchmarks_parser.py benchmark/iperf_$scenario_name.json)

    if [ -z "$goodput" ]; then goodput="0"; fi

    echo "$scenario_name,$avg_softirq,$goodput" >> $RESULTS_FILE
    echo "Result: SoftIRQ = $avg_softirq%, Goodput = $goodput Mbps"
    
    cleanup
}

echo "Starting Benchmark Suite..."
mkdir -p benchmark
cleanup

# --- Scenario 1: Baseline ---
# run_scenario "Baseline"

# # --- Scenario 2: iptables ---
# echo "Applying iptables drop rule (Targeted Mitigation)..."
# # We drop the attack traffic (Port 80) but allow legitimate traffic (Port 5201)
# ip netns exec victim iptables -A INPUT -p tcp --dport 80 -j DROP
# run_scenario "iptables"

# # --- Scenario 3: XDP Pass-Only ---
# echo "Attaching XDP Pass-Only program..."
# ip netns exec victim ip link set dev veth-victim xdp obj src/xdp_pass.bpf.o sec xdp
# run_scenario "XDP_Pass"
# ip netns exec victim ip link set dev veth-victim xdp off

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